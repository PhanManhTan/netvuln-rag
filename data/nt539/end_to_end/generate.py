"""One base model, the same question order, and two saved LoRA deltas. No optimizer."""
import hashlib
import json
import shutil
import sys
from pathlib import Path

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer, set_seed
from retrieve import run_retrieval

DATA, OUT, INPUT = map(Path,sys.argv[1:4])
MODEL="Qwen/Qwen2.5-1.5B-Instruct"
REV="989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
PARENT="e8d9a22f4e80efdaae6748dd975f820e1cb19f537cb75a7fe664f971240c318d"
DELTAS={"r8":"4d474d6323aabcf58dee3834e13dfb8acdad6054c858f850327f00dab1aecdfe",
        "grpo":"3922fceb573a074f21cf3f70ba625073e72a96fc9d28003373bd03ffb9413440"}
set_seed(539)
assert torch.cuda.is_available()


def read(path):
    return list(map(json.loads,path.read_bytes().splitlines()))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


parent=next(p for p in INPUT.rglob("adapter_model.safetensors") if p.parent.name=="sft" and sha(p)==PARENT)
weights={k:next(f for f in INPUT.rglob(k+".safetensors") if sha(f)==v) for k,v in DELTAS.items()}
for f in weights.values():
    assert sha(f.with_name("adapter_config.json"))=="981d826495dc4b68314fedf30d75e681155151820bca93a50944e34fac8d3d7c"
tokenizer=AutoTokenizer.from_pretrained(MODEL,revision=REV)
model=AutoModelForCausalLM.from_pretrained(MODEL,revision=REV,torch_dtype=torch.float16,
                                         attn_implementation="sdpa",device_map={"":0}).eval()
pad,eos=tokenizer.pad_token_id,tokenizer.eos_token_id
run_retrieval(model, tokenizer, MODEL)
application_only="--application-only" in sys.argv
cases=read(DATA/"questions.jsonl")
records={r["id"]:r for r in read(OUT/"retrieval.jsonl")}
test=[] if application_only else read(DATA/"training/test.jsonl")
assert len(records)==len(cases)==39 and len(test)==(0 if application_only else 96)
contract=("Answer published vulnerability questions. Use the current running version for a device. "
          "Do not infer exposure or patch status from a version alone. Return one JSON object with verdict, "
          "answer, asserted_cves and affected_cves. The last two fields must be arrays of CVE IDs. "
          "Use verdict affected for matches, out_of_scope for off-topic requests or a product without a version or "
          "device, insufficient_evidence if unable to establish a match. List every supported ID in the answer. ")
contract+=(
    "Use exactly four keys. verdict is a string. answer must be ONE plain string, never an array or object. "
    "asserted_cves and affected_cves are arrays of strings. No Markdown, extra keys or text outside JSON. "
    "For a verified list, include every supplied match exactly once in answer and once in each array, "
    "in source order. If there is no evidence, use empty arrays. "
)
cite=("Cite each CVE immediately with its [S#] source label. Use only the supplied evidence. "
      'Example of the shape only, replace the placeholders with actual IDs and labels: '
      '{"verdict":"affected","answer":"CVE-YYYY-NNNN [S1], CVE-YYYY-MMMM [S2]",'
      '"asserted_cves":["CVE-YYYY-NNNN","CVE-YYYY-MMMM"],"affected_cves":["CVE-YYYY-NNNN","CVE-YYYY-MMMM"]}')
direct=("Cite each CVE immediately with its full NVD detail URL. Never invent a reference. ")


def prompts(stage):
    rag=stage!="llm"
    for case in cases:
        r=records[case["id"]]
        prefix=case["question"]
        if case["inventory"]:
            prefix+="\nCollector: "+json.dumps(case["inventory"],separators=(",",":"))
        if rag and r["status"]!="answered":
            yield "application",case["id"],None
            continue
        if rag:
            prefix+="\nVerified release: "+r["version"]+"\nVerified matches for the requested filters:\n"
            prefix+="\n".join("[{source_id}] {vulnerability_id} | {url}".format(**c) for c in r["citations"])
        yield "application",case["id"],[dict(role="system",content=contract+(cite if rag else direct)),
                                         dict(role="user",content=prefix)]
    for case in test:
        # The archived test is a separate, supplied-evidence diagnostic.
        if rag:
            messages=case["messages"][:2]
        else:
            user=case["messages"][1]["content"].split("\n[S",1)[0]
            assert "\n[S" not in user
            messages=[dict(role="system",content=contract+direct+"Correct false premises explicitly."),
                      dict(role="user",content=user)]
        yield "diagnostic",case["id"],messages


@torch.inference_mode()
def evaluate(stage):
    model.eval()
    groups={"application":[],"diagnostic":[]}
    answers=[]
    for suite,key,messages in prompts(stage):
        if messages is None:
            answers.append(dict(suite=suite,id=key,gate=records[key]["status"],raw=None,clipped=False))
        else:
            tokens=tokenizer.apply_chat_template(messages,add_generation_prompt=True,tokenize=True)
            digest=hashlib.sha256(json.dumps(messages,sort_keys=True).encode()).hexdigest()
            groups[suite].append((key,tokens,digest))
    for suite,items in groups.items():
        items.sort(key=lambda x:len(x[1]))
        for offset in range(0,len(items),8):
            batch=items[offset:offset+8]
            width=max(len(t) for _,t,_ in batch)
            ids=torch.tensor([[pad]*(width-len(t))+t for _,t,_ in batch],device="cuda")
            output=model.generate(input_ids=ids,attention_mask=ids.ne(pad),do_sample=False,use_cache=True,
                    max_new_tokens=1600 if suite=="application" else 320,eos_token_id=eos,pad_token_id=pad)
            for (key,t,digest),tail in zip(batch,output[:,width:].tolist(),strict=True):
                cut=eos not in tail
                if not cut:
                    tail=tail[:tail.index(eos)]
                answers.append(dict(suite=suite,id=key,gate=None,raw=tokenizer.decode(tail,skip_special_tokens=True),
                                   clipped=cut,prompt_sha256=digest,input_tokens=len(t),output_tokens=len(tail)))
            print("Evaluation",stage,suite,offset+len(batch),flush=True)
    assert len(answers)==len(cases)+len(test)
    (OUT/(stage+".jsonl")).write_text("".join(json.dumps(r)+"\n" for r in answers))


evaluate("llm")
evaluate("rag")
base=PeftModel.from_pretrained(model,str(parent.parent)).merge_and_unload(safe_merge=True)
for name,path in weights.items():
    folder=DATA.parent/("adapter-"+name)
    folder.mkdir(exist_ok=True)
    shutil.copyfile(path,folder/"adapter_model.safetensors")
    shutil.copyfile(path.with_name("adapter_config.json"),folder/"adapter_config.json")
    if name=="r8":
        model=PeftModel.from_pretrained(base,str(folder),adapter_name=name)
    else:
        model.load_adapter(str(folder),adapter_name=name)
    model.set_adapter(name)
    evaluate("rag_sft" if name=="r8" else "rag_sft_grpo")
(OUT/"run.json").write_text(json.dumps(dict(model=MODEL,revision=REV,seed=539,gpu=torch.cuda.get_device_name(),
                            parent=PARENT,adapters=DELTAS,top_k=20,router=MODEL,shared_base=True,application_only=application_only),indent=2))

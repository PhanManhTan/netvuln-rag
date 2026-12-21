"""Build the follow-up notebook from the frozen output of the local retrieval stage."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parents[2]/"artifacts/nt539-public"
OUT = BASE/"rank-replay"
OUT.mkdir(exist_ok=True)
rows = [json.loads(x) for x in (HERE/"results/pipeline.jsonl").read_bytes().splitlines()]
assert len(rows) == 19 and sum(x["status"] == "answered" for x in rows) == 9
system = json.loads((HERE.parent/"p0/cases/probe.jsonl").read_bytes().splitlines()[0])["messages"][0]
requests = []
for row in rows:
    if row["status"] != "answered":
        continue
    citations = row["citations"]
    for mode, size in [("whole",len(citations)), ("four",4)]:
        for start in range(0,len(citations),size):
            entries = citations[start:start+size]
            title = row["question"] + "\nVerified release: " + row["version"]
            title += "\nReport every verified match in this batch only. Cite each ID separately."
            evidence = [f"[S{i}] {c['vulnerability_id']} | version match confirmed | {c['url']}"
                        for i,c in enumerate(entries,1)]
            requests.append(dict(id=row["id"], mode=mode, start=start, text="\n".join([title]+evidence)))
(HERE/"results/requests.jsonl").write_bytes("".join(json.dumps(x)+"\n" for x in requests).encode())
setup = (HERE/"sweep.py").read_text().split("def read(split)")[0]
setup = setup.replace("# INSERT_P0_REWARD","").replace("working/ranks","working/replay")
setup = setup.replace('DATA = next(p.parent for p in INPUT.rglob("varied.jsonl") if "nt539-p0-cases" in str(p))','')
setup += '''
import shutil
base = AutoModelForCausalLM.from_pretrained(MODEL, revision=REV, torch_dtype=torch.float16,
                                             device_map={"": 0}, attn_implementation="sdpa")
base = PeftModel.from_pretrained(base, str(parent)).merge_and_unload(safe_merge=True)
expected = {"r8":"4d474d6323aabcf58dee3834e13dfb8acdad6054c858f850327f00dab1aecdfe",
            "grpo":"3922fceb573a074f21cf3f70ba625073e72a96fc9d28003373bd03ffb9413440"}
model = None
for name, checksum in expected.items():
    weights = next(INPUT.rglob(name+".safetensors"))
    assert hashlib.sha256(weights.read_bytes()).hexdigest() == checksum
    path = Path("/kaggle/temp")/name
    path.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(weights,path/"adapter_model.safetensors")
    shutil.copyfile(weights.with_name("adapter_config.json"),path/"adapter_config.json")
    if model is None:
        model = PeftModel.from_pretrained(base,str(path),adapter_name=name)
    else:
        model.load_adapter(str(path),adapter_name=name)
'''
script = (HERE/"sweep.py").read_text()
loop = script[script.index("@torch.no_grad()"):script.index("def evaluate(name)")] + '''
prompts = [tokenizer.apply_chat_template([system,dict(role="user",content=r["text"])],
           tokenize=True,add_generation_prompt=True) for r in requests]
for name in expected:
    model.set_adapter(name)
    with (OUT/(name+".jsonl")).open("w") as f:
        for offset in range(0,len(prompts),6):
            tails = generate(prompts[offset:offset+6])
            for r,t in zip(requests[offset:offset+6],tails,strict=True):
                result = dict(id=r["id"],mode=r["mode"],start=r["start"],clipped=eos not in t,
                              raw=tokenizer.decode(t,skip_special_tokens=True))
                f.write(json.dumps(result)+"\\n")
            print("Inference",name,offset+len(tails),flush=True)
print("Finished",flush=True)
'''
if "--long" in sys.argv:
    # Keep all nine lists, adapters and decoding parameters. Only the cap and batch composition change.
    requests = [r for r in requests if r["mode"]=="whole"]
    loop = loop.replace("max_new_tokens=480", "max_new_tokens=1600")
    setup = setup.replace("working/replay", "working/long_replay")
payload = "system = "+repr(system)+"\nrequests = "+repr(requests)+"\n"
cells = [dict(cell_type="markdown", id="intro", metadata={}, source=["# Qwen2.5 verified list replay\n",
         "Compare the rank-8 SFT and GRPO adapters from version 1. Only question and evidence fields enter the generator."])]
for i, code in enumerate((setup,payload,loop)):
    compile(code,"cell","exec")
    cells.append(dict(cell_type="code", id=f"stage-{i}", execution_count=None, metadata={}, outputs=[],source=code.splitlines(True)))
doc = dict(nbformat=4, nbformat_minor=5, metadata={"kernelspec":{"display_name":"Python 3","language":"python","name":"python3"}}, cells=cells)
meta = json.loads((BASE/"rank-kernel/kernel-metadata.json").read_bytes())
meta.update(kernel_type="notebook",code_file="qwen25.ipynb",dataset_sources=["sukemcute/netvuln-nt539-rank-deltas-20261221"])
assert meta["is_private"]
(OUT/"qwen25.ipynb").write_bytes((json.dumps(doc,indent=1)+"\n").encode())
(OUT/"kernel-metadata.json").write_bytes((json.dumps(meta,indent=2)+"\n").encode())
print("Prepared",len(requests),"prompts per adapter.")

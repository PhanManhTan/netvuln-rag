"""Small continuation experiment. Only probe responses are generated."""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

subprocess.run([sys.executable, "-m", "pip", "install", "-q", "transformers==4.57.6", "peft==0.17.1"], check=True)
import torch
from peft import PeftModel, get_peft_model_state_dict, set_peft_model_state_dict
from transformers import AutoModelForCausalLM, AutoTokenizer, set_seed

SEED = 539
MODEL = "Qwen/Qwen2.5-1.5B-Instruct"
REV = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
HASHES = {
    "control": "b1a667900253d1b07a6da39b1c20a061a6524e604004ab6f12818081c0f97220",
    "varied": "44adee4aff88d2d639dad065b3939027a0c0ed7382a8b63f2b78612e75d655d9",
    "probe": "31b25f44723e0264942ced1ed52a18f8b9079e8f7ca4774928301df736e820cd",
}
OUT = Path("/kaggle/working/p0")
OUT.mkdir(exist_ok=True)
DATA = next(p.parent for p in Path("/kaggle/input").rglob("probe.jsonl") if "netvuln-nt539-p0-cases" in str(p))
set_seed(SEED)
assert torch.cuda.is_available()
print(torch.cuda.get_device_name(), DATA, flush=True)
tokenizer = AutoTokenizer.from_pretrained(MODEL, revision=REV)
pad, eos = tokenizer.pad_token_id, tokenizer.eos_token_id


def save(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2) + "\n")


def read(split):
    raw = (DATA / f"{split}.jsonl").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == HASHES[split]
    result = []
    for line in raw.splitlines():
        row = json.loads(line)
        msgs = row["messages"]
        prompt = tokenizer.apply_chat_template(msgs[:2], tokenize=True, add_generation_prompt=True)
        target = tokenizer.encode(msgs[-1]["content"], add_special_tokens=False) + [eos]
        result.append((row, prompt, target))
    return result


def padded(rows, left=False, fill=None):
    n = max(map(len, rows))
    def one(row):
        padding = [pad if fill is None else fill] * (n - len(row))
        return padding + row if left else row + padding
    return torch.tensor([one(r) for r in rows], device="cuda")


def score(row, text):
    gold = json.loads(row["messages"][-1]["content"])
    evidence = row["metadata"]["evidence_map"]
    try:
        data = json.loads(text)
        if not isinstance(data, dict) or not isinstance(data.get("answer"), str):
            raise ValueError
        if not all(isinstance(data.get(k), list) and all(isinstance(v, str) for v in data[k])
                   for k in ("asserted_cves", "affected_cves")):
            raise ValueError
        found = set(data["affected_cves"])
        claims = set(data["asserted_cves"])
        correct = data.get("verdict") == gold["verdict"] and found == set(gold["affected_cves"]) and claims == set(gold["asserted_cves"])
        answer = data["answer"]
        citations = re.findall(r"(CVE-\d{4}-\d{4,})\s*\[(S\d+)\]", answer)
        valid = {c for c, label in citations if evidence.get(label) == c}
        grounded = (valid == set(gold["asserted_cves"]) and len(citations) == len(re.findall(r"\[S\d+\]", answer))
                    and all(evidence.get(label) == c for c, label in citations)
                    and set(re.findall(r"CVE-\d{4}-\d{4,}", answer)) == valid)
        unsupported = (claims | found | set(re.findall(r"CVE-\d{4}-\d{4,}", answer))) - set(evidence.values())
        reward = .15 + .55 * correct + .30 * grounded - .5 * bool(unsupported)
        return dict(exact=correct and grounded, claims_exact=correct, grounded=grounded, reward=reward)
    except (TypeError, ValueError):
        return dict(exact=False, claims_exact=False, grounded=False, reward=-.5)


@torch.no_grad()
def generate(prompts):
    model.eval()
    tokens = padded(prompts, True)
    outputs = model.generate(input_ids=tokens, attention_mask=tokens.ne(pad), max_new_tokens=480, do_sample=False,
                             use_cache=True, eos_token_id=eos, pad_token_id=pad)
    tails = outputs[:, tokens.size(1):].tolist()
    return [t[:t.index(eos)+1] if eos in t else t for t in tails]


def evaluate(stage, items):
    rows = []
    for start in range(0, len(items), 6):
        batch = items[start:start+6]
        for (item, _, _), tail in zip(batch, generate([p for _, p, _ in batch]), strict=True):
            text = tokenizer.decode(tail, skip_special_tokens=True)
            rows.append(dict(id=item["id"], raw=text, clipped=eos not in tail, **score(item, text)))
    (OUT / (stage + ".jsonl")).write_text("".join(json.dumps(r) + "\n" for r in rows))
    scores[stage] = {"n": len(rows), **{k: sum(r[k] for r in rows) for k in ("exact", "claims_exact", "grounded", "clipped")}}
    print(stage, scores[stage], flush=True)
    save("scores.json", scores)


probe = read("probe")
scores = {}
model = AutoModelForCausalLM.from_pretrained(MODEL, revision=REV, torch_dtype=torch.float16,
                                             attn_implementation="sdpa", device_map={"": 0})
SFT_SHA = "e8d9a22f4e80efdaae6748dd975f820e1cb19f537cb75a7fe664f971240c318d"
checkpoint = next(p for p in Path("/kaggle/input").rglob("adapter_model.safetensors")
                  if p.parent.name == "sft" and hashlib.sha256(p.read_bytes()).hexdigest() == SFT_SHA)
model = PeftModel.from_pretrained(model, str(checkpoint.parent), is_trainable=True)
params = [p for p in model.parameters() if p.requires_grad]
assert all(p.dtype == torch.float32 for p in params)
model.print_trainable_parameters()
model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
# Score only response tokens. Avoid allocating vocabulary logits for the input prefix.
def token_losses(batch):
    ids = padded([p + t for p, t in batch])
    hidden = model.base_model.model.model(input_ids=ids, attention_mask=ids.ne(pad), use_cache=False).last_hidden_state
    lengths = [len(t) for _, t in batch]
    causal = torch.cat([hidden[i, len(p)-1:len(p)+len(t)-1] for i, (p, t) in enumerate(batch)])
    labels = torch.tensor([v for _, t in batch for v in t], device="cuda")
    logits = model.get_output_embeddings()(causal)
    return torch.nn.functional.cross_entropy(logits.float(), labels, reduction="none").split(lengths)


import math

# Both arms restore the same SFT tensors before seeing their 144 examples.
parent = {k: v.detach().cpu().clone() for k, v in get_peft_model_state_dict(model).items()}
run = dict(model=MODEL, revision=REV, sft_sha256=SFT_SHA, hashes=HASHES, seed=SEED,
           gpu=torch.cuda.get_device_name(), lr=5e-5, effective_batch=8, training={})
evaluate("parent", probe)
for name in ("control", "varied"):
    samples = read(name)
    assert len(samples) == 144 and len(probe) == 48
    set_seed(SEED)
    set_peft_model_state_dict(model, parent)
    assert all(torch.equal(v.detach().cpu(), parent[k]) for k, v in get_peft_model_state_dict(model).items())
    optimizer = torch.optim.AdamW(params, lr=run["lr"])
    scaler = torch.amp.GradScaler("cuda", init_scale=16)
    model.train()
    losses = []
    print("Training", name, flush=True)
    for start in range(0, len(samples), 8):
        batch = samples[start:start+8]
        optimizer.zero_grad(set_to_none=True)
        total = 0.
        for _, prompt, target in batch:
            # Equal weight for every example regardless of list length.
            loss = token_losses([(prompt, target)])[0].mean() / len(batch)
            total += float(loss.detach())
            scaler.scale(loss).backward()
            del loss
        scaler.unscale_(optimizer)
        norm = torch.nn.utils.clip_grad_norm_(params, 1.)
        assert math.isfinite(total) and torch.isfinite(norm)
        scaler.step(optimizer)
        scaler.update()
        losses.append(total)
        if start % 32 == 0:
            print(name, start, total, flush=True)
    run["training"][name] = dict(losses=losses, rows=len(samples),
        input_tokens=sum(len(p) for _, p, t in samples), target_tokens=sum(len(t) for _, p, t in samples))
    save("run.json", run)
    model.save_pretrained(OUT / name, safe_serialization=True)
    evaluate(name, probe)
print("Finished", flush=True)

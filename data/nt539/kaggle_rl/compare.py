"""NT539 paired RLOO and GRPO comparison on a single Kaggle GPU. All inputs are synthetic or public."""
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
    "test": "b4bfbf2876edad3774019e12addc950f9f7c6d937be9d7f118279388435698b7",
    "train": "cf8ed387da7bbd7d93edb953e8106aaf4a559995f950efc0d65b60f576566d9f",
    "validation": "b94108879829d326a7af0d5f85e700a084b0ea2d16790ce33fd96ce8e22b2693",
}
OUT = Path("/kaggle/working/rl-comparison")
OUT.mkdir(exist_ok=True)
DATA = next(p.parent for p in Path("/kaggle/input").rglob("train.jsonl") if "netvuln-nt539-english" in str(p))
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
def generate(prompts, sample=False):
    model.eval()
    tokens = padded(prompts, True)
    options = dict(temperature=1., top_p=1., top_k=0) if sample else {}
    outputs = model.generate(input_ids=tokens, attention_mask=tokens.ne(pad), max_new_tokens=192, do_sample=sample,
                             use_cache=True, eos_token_id=eos, pad_token_id=pad, **options)
    tails = outputs[:, tokens.size(1):].tolist()
    return [t[:t.index(eos)+1] if eos in t else t for t in tails]


def evaluate(stage, items):
    rows = []
    for start in range(0, len(items), 8):
        batch = items[start:start+8]
        for (item, _, _), tail in zip(batch, generate([p for _, p, _ in batch]), strict=True):
            text = tokenizer.decode(tail, skip_special_tokens=True)
            rows.append(dict(id=item["id"], raw=text, clipped=eos not in tail, **score(item, text)))
    (OUT / (stage + ".jsonl")).write_text("".join(json.dumps(r) + "\n" for r in rows))
    scores[stage] = {"n": len(rows), **{k: sum(r[k] for r in rows) for k in ("exact", "claims_exact", "grounded", "clipped")}}
    print(stage, scores[stage], flush=True)
    save("scores.json", scores)


train, dev = read("train"), read("validation")
print("Loaded", len(train), len(dev), flush=True)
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


def save_adapter(name):
    model.save_pretrained(OUT / name, safe_serialization=True)



# Four examples per scenario, sampled in frozen training order. No validation or test examples.
from collections import Counter
import math
counts = Counter()
plan = []
for item, p, _ in train:
    scenario = item["metadata"]["scenario"]
    if counts[scenario] < 4:
        plan.append((item, p))
        counts[scenario] += 1
assert len(plan) == 48 and set(counts.values()) == {4}
parent = {k: v.detach().cpu().clone() for k, v in get_peft_model_state_dict(model).items()}
methods = ("grpo", "rloo")
states = {}
summary = {}
for method in methods:
    set_peft_model_state_dict(model, parent)
    assert all(torch.equal(v.detach().cpu(), parent[k]) for k, v in get_peft_model_state_dict(model).items())
    optimizer = torch.optim.AdamW(params, lr=5e-6)
    scaler = torch.amp.GradScaler("cuda", init_scale=16)
    optimizer.zero_grad(set_to_none=True)
    history = []
    # Three prompt groups per step. Each group samples four responses with the current policy.
    for start in range(0, len(plan), 3):
        batch = plan[start:start+3]
        set_seed(SEED + start)
        tails = generate([p for _, p in batch for _ in range(4)], sample=True)
        active = []
        step = dict(seed=SEED+start, groups=[])
        for j, (item, p) in enumerate(batch):
            responses = tails[4*j:4*j+4]
            texts = [tokenizer.decode(t, skip_special_tokens=True) for t in responses]
            rewards = torch.tensor([score(item, t)["reward"] for t in texts], device="cuda")
            group = dict(id=item["id"], rewards=rewards.tolist(), texts=texts,
                         clipped=sum(eos not in t for t in responses))
            if rewards.std(unbiased=False) > 1e-5 and not group["clipped"]:
                if method == "grpo":
                    adv = (rewards - rewards.mean()) / (rewards.std(unbiased=False) + 1e-6)
                else:
                    adv = rewards - (rewards.sum() - rewards) / (len(rewards) - 1)
                group["advantages"] = adv.tolist()
                active.append((p, responses, adv))
            step["groups"].append(group)
        if active:
            model.train()
            for p, responses, adv in active:
                losses = token_losses([(p, t) for t in responses])
                # GRPO averages token log probabilities. RLOO uses one sequence action.
                # Divide the RLOO sum by a fixed constant to keep loss scales comparable.
                nll = torch.stack([x.mean() if method == "grpo" else x.sum()/96 for x in losses])
                loss = (nll * adv).mean() / len(active)
                scaler.scale(loss).backward()
                del losses, nll, loss
            scaler.unscale_(optimizer)
            step["grad_norm"] = float(torch.nn.utils.clip_grad_norm_(params, 1.))
            assert math.isfinite(step["grad_norm"])
            scaler.step(optimizer)
            scaler.update()
            optimizer.zero_grad(set_to_none=True)
        history.append(step)
        print(method, start+3, "groups", len(active), "active", step.get("grad_norm"), flush=True)
        save(method+"-steps.json", history)
    summary[method] = dict(updates=sum("grad_norm" in s for s in history),
                           active=sum("advantages" in g for s in history for g in s["groups"]))
    save_adapter(method)
    states[method] = {k: v.detach().cpu().clone() for k, v in get_peft_model_state_dict(model).items()}
    evaluate(method+"-validation", dev)
# Use the parent scores recorded on the unchanged validation set. Prefer the parent on ties.
parent_scores = json.loads((checkpoint.parent.parent / "scores.json").read_bytes())
candidates = {"sft": parent_scores["sft-validation"]["exact"],
              **{m: scores[m+"-validation"]["exact"] for m in methods}}
winner = max(candidates, key=candidates.get)
save("run.json", dict(model=MODEL, revision=REV, hashes=HASHES, seed=SEED, sft_sha256=SFT_SHA,
                      gpu=torch.cuda.get_device_name(), chosen_on_validation=winner, validation=candidates,
                      groups_per_method=len(plan), samples_per_group=4, steps=summary))
test = read("test")
for method in methods:
    set_peft_model_state_dict(model, states[method])
    evaluate(method+"-test", test)
print("Finished", flush=True)

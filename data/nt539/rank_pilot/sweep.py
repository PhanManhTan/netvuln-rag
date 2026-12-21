"""Train rank-specific deltas over a frozen, merged parent. Package with prepare.py."""
import hashlib
import json
import math
import subprocess
import sys
from collections import Counter
from pathlib import Path

subprocess.run([sys.executable, "-m", "pip", "install", "-q", "transformers==4.57.6", "peft==0.17.1"], check=True)
import torch
from peft import LoraConfig, PeftModel, get_peft_model
from transformers import AutoModelForCausalLM, AutoTokenizer, set_seed

# INSERT_P0_REWARD

MODEL = "Qwen/Qwen2.5-1.5B-Instruct"
REV = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
PARENT = "e8d9a22f4e80efdaae6748dd975f820e1cb19f537cb75a7fe664f971240c318d"
HASHES = {"varied": "44adee4aff88d2d639dad065b3939027a0c0ed7382a8b63f2b78612e75d655d9",
          "probe": "31b25f44723e0264942ced1ed52a18f8b9079e8f7ca4774928301df736e820cd"}
SEED = 539
OUT = Path("/kaggle/working/ranks")
OUT.mkdir(exist_ok=True)
INPUT = Path("/kaggle/input")
DATA = next(p.parent for p in INPUT.rglob("varied.jsonl") if "nt539-p0-cases" in str(p))
parent = next(p.parent for p in INPUT.rglob("adapter_model.safetensors") if p.parent.name == "sft"
              and hashlib.sha256(p.read_bytes()).hexdigest() == PARENT)
set_seed(SEED)
print(torch.cuda.get_device_name(), flush=True)
tokenizer = AutoTokenizer.from_pretrained(MODEL, revision=REV)
pad, eos = tokenizer.pad_token_id, tokenizer.eos_token_id


def read(split):
    body = (DATA / (split + ".jsonl")).read_bytes()
    assert hashlib.sha256(body).hexdigest() == HASHES[split]
    dataset = []
    for line in body.splitlines():
        row = json.loads(line)
        messages = row["messages"]
        p = tokenizer.apply_chat_template(messages[:2], tokenize=True, add_generation_prompt=True)
        target = tokenizer.encode(messages[2]["content"], add_special_tokens=False) + [eos]
        dataset.append((row, p, target))
    return dataset


def grade(row, text):
    gold = json.loads(row["messages"][2]["content"])
    return score(text, gold["affected_cves"], gold["asserted_cves"], row["metadata"]["evidence_map"], facts(row))


def save(name, content):
    (OUT / name).write_text(json.dumps(content, indent=2) + "\n")


def checkpoint(name):
    model.save_pretrained(OUT / name, selected_adapters=[model.active_adapter], safe_serialization=True)


def nll(p, t):
    ids = torch.tensor([p + t], device="cuda")
    h = model.base_model.model.model(input_ids=ids, use_cache=False).last_hidden_state
    logits = model.get_output_embeddings()(h[0, len(p)-1:-1])
    return torch.nn.functional.cross_entropy(logits.float(), ids[0, len(p):])


@torch.no_grad()
def generate(prompts, sample=False):
    model.eval()
    n = max(map(len, prompts))
    inputs = torch.tensor([[pad]*(n-len(p))+p for p in prompts], device="cuda")
    options = dict(temperature=1., top_p=1., top_k=0) if sample else {}
    tokens = model.generate(input_ids=inputs, attention_mask=inputs.ne(pad), do_sample=sample,
                            max_new_tokens=480, pad_token_id=pad, eos_token_id=eos, use_cache=True, **options)
    return [t[:t.index(eos)+1] if eos in t else t for t in tokens[:, n:].tolist()]


def evaluate(name):
    rows = []
    for offset in range(0, len(dev), 6):
        batch = dev[offset:offset+6]
        tails = generate([p for _, p, _ in batch])
        for (row, _, _), tail in zip(batch, tails, strict=True):
            answer = tokenizer.decode(tail, skip_special_tokens=True)
            rows.append(dict(id=row["id"], raw=answer, clipped=eos not in tail, **grade(row, answer)))
    (OUT / (name+".jsonl")).write_text("".join(json.dumps(row)+"\n" for row in rows))
    stats = dict(exact=sum(r["exact"] for r in rows), missed=sum(r.get("missed", 0) for r in rows),
                 invalid=sum(not r["valid"] for r in rows), clipped=sum(r["clipped"] for r in rows))
    run["scores"][name] = stats
    print(name, stats, flush=True)
    save("run.json", run)


def step():
    scaler.unscale_(optimizer)
    norm = float(torch.nn.utils.clip_grad_norm_(params, 1.))
    assert math.isfinite(norm)
    scaler.step(optimizer)
    scaler.update()
    optimizer.zero_grad(set_to_none=True)
    return norm


train, dev = read("varied"), read("probe")
assert len(train) == 144 and len(dev) == 48
base = AutoModelForCausalLM.from_pretrained(MODEL, revision=REV, torch_dtype=torch.float16,
                                             device_map={"": 0}, attn_implementation="sdpa")
base = PeftModel.from_pretrained(base, str(parent)).merge_and_unload(safe_merge=True)
run = dict(model=MODEL, revision=REV, parent=PARENT, hashes=HASHES, seed=SEED,
           gpu=torch.cuda.get_device_name(), training={}, scores={})
model = None
for rank in (4, 8, 16):
    name = f"r{rank}"
    set_seed(SEED)
    config = LoraConfig(task_type="CAUSAL_LM", r=rank, lora_alpha=2*rank, lora_dropout=0,
                        target_modules=["q_proj", "v_proj"])
    if model is None:
        model = get_peft_model(base, config, adapter_name=name)
        model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    else:
        model.add_adapter(name, config)
    model.set_adapter(name)
    params = [p for key, p in model.named_parameters() if p.requires_grad]
    for param in params:
        param.data = param.data.float()
    assert params and all(f".{name}." in key and p.dtype == torch.float32 for key,p in model.named_parameters() if p.requires_grad)
    optimizer = torch.optim.AdamW(params, lr=5e-5)
    scaler = torch.amp.GradScaler("cuda", init_scale=16)
    model.train()
    losses = []
    print("Training", name, sum(p.numel() for p in params), flush=True)
    for start in range(0, len(train), 8):
        total = 0.
        for _, p, t in train[start:start+8]:
            loss = nll(p, t)/8
            total += float(loss.detach())
            scaler.scale(loss).backward()
            del loss
        step()
        losses.append(total)
    run["training"][name] = dict(losses=losses, parameters=sum(p.numel() for p in params))
    checkpoint(name)
    evaluate(name)

# Rank selection uses development exact, fewer missing matches, then smaller rank.
def key(name):
    stats = run["scores"][name]
    return (stats["exact"], -stats["missed"]-69*stats["invalid"], -int(name[1:]))


chosen = max(run["scores"], key=key)
run["chosen"] = chosen
model.set_adapter(chosen)
params = [p for p in model.parameters() if p.requires_grad]
optimizer = torch.optim.AdamW(params, lr=5e-6)
scaler = torch.amp.GradScaler("cuda", init_scale=16)
optimizer.zero_grad(set_to_none=True)
counts = Counter()
groups = []
for row, p, _ in train:
    kind = row["metadata"]["kind"]
    if counts[kind] == 2:
        continue
    counts[kind] += 1
    set_seed(SEED+len(groups))
    tails = generate([p]*4, True)
    texts = [tokenizer.decode(x, skip_special_tokens=True) for x in tails]
    rewards = torch.tensor([grade(row, text)["reward"] for text in texts], device="cuda")
    group = dict(id=row["id"], texts=texts, rewards=rewards.tolist(), clipped=sum(eos not in x for x in tails))
    if not group["clipped"] and rewards.std(unbiased=False) > 1e-5:
        adv = (rewards-rewards.mean())/(rewards.std(unbiased=False)+1e-6)
        model.train()
        for tail, weight in zip(tails, adv):
            scaler.scale(nll(p, tail)*weight/4).backward()
        group["grad_norm"] = step()
    groups.append(group)
    save("groups.json", groups)
    print("GRPO", len(groups), group.get("grad_norm"), flush=True)
assert len(groups) == 16
run["updates"] = sum("grad_norm" in g for g in groups)
checkpoint("grpo")
evaluate("grpo")
print("Finished", flush=True)

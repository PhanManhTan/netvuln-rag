"""Continue a Qwen3.5-2B SFT adapter with GRPO on list questions from the SFT v2 training split.

    python -m training.grpo_qwen35 --data <sft-v2 folder> --adapter <sft adapter> --output <dir>

Each prompt gets several sampled replies. training.p0_reward grades them against the supplied evidence,
and one LoRA update follows when the rewards differ. The output holds an adapter for load_adapter.
"""
import argparse
import json
from pathlib import Path
import random
from time import perf_counter

import torch

from data.nt539.end_to_end.qwen35.load_adapter import load_adapter
from training.p0_reward import score
from training.sft_qwen35 import completion_loss

SEED = 539
KINDS = {"list", "device", "year", "severity", "device_year", "year_severity"}
LONG = 8  # Copying mistakes appear in longer lists, so most prompts have at least this many CVEs.


def select(path, count, max_tokens=4500):
    """Take three quarters of the prompts from long lists, in a fixed random order."""
    rows = [json.loads(line) for line in path.read_text(encoding="utf8").splitlines()]
    rows = [r for r in rows if r["metadata"]["kind"] in KINDS and r["metadata"]["matches"]
            and r["metadata"]["prompt_tokens"] + r["metadata"]["target_tokens"] <= max_tokens]
    long = [r for r in rows if r["metadata"]["matches"] >= LONG]
    short = [r for r in rows if r["metadata"]["matches"] < LONG]
    rng = random.Random(SEED)
    many = min(len(long), count - count // 4)
    chosen = rng.sample(long, many) + rng.sample(short, min(len(short), count - many))
    rng.shuffle(chosen)
    return chosen


def reward(row, text):
    target = json.loads(row["messages"][-1]["content"])
    return score(text, target["affected_cves"], target["asserted_cves"], row["metadata"]["evidence_map"],
                 {"scenario": row["metadata"]["kind"]})["reward"]


@torch.no_grad()
def sample(model, tokenizer, prompt, size, limit, temperature):
    """Return completions through their first end token. A reply that never ends keeps every token."""
    model.eval()
    batch = torch.tensor([prompt] * size, device=model.device)
    eos = tokenizer.eos_token_id
    out = model.generate(input_ids=batch, attention_mask=torch.ones_like(batch), do_sample=True, top_k=0, top_p=1.,
                         temperature=temperature, max_new_tokens=limit, use_cache=True, eos_token_id=eos,
                         pad_token_id=tokenizer.pad_token_id)[:, len(prompt):].tolist()
    return [t[:t.index(eos) + 1] if eos in t else t for t in out]


def advantages(rewards):
    values = torch.tensor(rewards)
    spread = values.std(unbiased=False)
    return None if spread <= 1e-5 else ((values - values.mean()) / (spread + 1e-6)).tolist()


def update(model, optimizer, weights, prompt, replies, scale):
    model.train()
    optimizer.zero_grad(set_to_none=True)
    for reply, advantage in zip(replies, scale, strict=True):
        (advantage * completion_loss(model, prompt, reply) / len(replies)).backward()
    norm = float(torch.nn.utils.clip_grad_norm_(weights, 1.))
    if not norm < float("inf"):
        raise RuntimeError("Gradient is not finite")
    optimizer.step()
    return norm


def train(model, tokenizer, rows, output, *, group, lr, temperature, minutes, probe):
    weights = [p for n, p in model.named_parameters() if ".lora_" in n]
    model.requires_grad_(False)
    for weight in weights:
        weight.requires_grad_(True)
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    optimizer = torch.optim.AdamW(weights, lr=lr, weight_decay=0.)
    start, log = perf_counter(), []
    for index, row in enumerate(rows, 1):
        torch.manual_seed(SEED + index)
        prompt = tokenizer.apply_chat_template(row["messages"][:2], tokenize=True, add_generation_prompt=True,
                                               enable_thinking=False, return_dict=False)
        limit = int(row["metadata"]["target_tokens"] * 1.25) + 64
        replies = sample(model, tokenizer, prompt, group, limit, temperature)
        texts = tokenizer.batch_decode(replies, skip_special_tokens=True)
        # A reply that hit the limit is unfinished, so it gets the lowest reward even if it parses.
        rewards = [reward(row, text) if tokens[-1] == tokenizer.eos_token_id else -1.
                   for text, tokens in zip(texts, replies, strict=True)]
        scale = advantages(rewards)
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
        norm = None if scale is None else update(model, optimizer, weights, prompt, replies, scale)
        taken = (perf_counter() - start) / 60
        log.append(dict(id=row["id"], matches=row["metadata"]["matches"], rewards=rewards, grad_norm=norm,
                        clipped=sum(t[-1] != tokenizer.eos_token_id for t in replies), minutes=round(taken, 1)))
        updates = sum(r["grad_norm"] is not None for r in log)
        (output / "groups.json").write_text(json.dumps(log, indent=1) + "\n", encoding="utf8")
        print("GRPO", index, "/", len(rows), "mean reward", round(sum(rewards) / group, 3), "updates", updates,
              round(taken, 1), "min", flush=True)
        if index == probe and not updates:
            raise RuntimeError(f"No RL signal: {probe} groups had identical rewards")
        if taken > minutes:
            print("Time budget reached", flush=True)
            break
    model.gradient_checkpointing_disable()
    model.eval()
    model.save_pretrained(output / "adapter", safe_serialization=True)
    report = dict(groups=len(log), updates=updates, group_size=group, lr=lr, temperature=temperature, seed=SEED,
                  clipped=sum(r["clipped"] for r in log), minutes=round(taken, 1),
                  mean_reward=round(sum(sum(r["rewards"]) for r in log) / len(log) / group, 4))
    (output / "run.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
    print("Finished", report, flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--adapter", required=True, help="Folder of the SFT adapter to continue")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prompts", type=int, default=160)
    parser.add_argument("--group", type=int, default=6, help="Sampled replies per prompt")
    parser.add_argument("--lr", type=float, default=1e-5)
    parser.add_argument("--temperature", type=float, default=1.)
    parser.add_argument("--minutes", type=float, default=180, help="Stop starting new prompts after this time")
    parser.add_argument("--probe", type=int, default=30, help="Fail if this many groups give no update")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    rows = select(args.data / "train.jsonl", args.prompts)
    tokenizer, model = load_adapter("sft", repo=args.adapter)
    train(model, tokenizer, rows, args.output, group=args.group, lr=args.lr, temperature=args.temperature,
          minutes=args.minutes, probe=args.probe)


if __name__ == "__main__":
    main()

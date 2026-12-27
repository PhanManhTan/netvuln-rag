"""LoRA SFT of the Qwen3.5-2B text model on the SFT v2 chats, in fp32 on one or two T4s.

    torchrun --nproc-per-node 2 -m training.sft_qwen35 --data <sft-v2 folder> --output <dir>

Prompts are tokenized exactly as in evaluation.generation_validation, with thinking disabled. The loss
covers the assistant JSON and the end token. Every epoch leaves an adapter for data.nt539 load_adapter.
"""
import argparse
import json
import math
import os
from pathlib import Path
import random
from time import perf_counter

import torch
import torch.distributed as dist
from torch.utils.checkpoint import checkpoint

from data.nt539.end_to_end.qwen35.load_adapter import BASE, REVISION

SEED = 539
CHUNK = 256  # Target tokens per block of logits. A full block for 4,000 tokens would exhaust a T4.


def read_rows(path, tokenizer):
    rows = []
    for line in path.read_text(encoding="utf8").splitlines():
        *chat, reply = json.loads(line)["messages"]
        prompt = tokenizer.apply_chat_template(chat, tokenize=True, add_generation_prompt=True,
                                               enable_thinking=False, return_dict=False)
        rows.append((prompt, tokenizer.encode(reply["content"], add_special_tokens=False) + [tokenizer.eos_token_id]))
    return rows


def load_model():
    """Attach a rank-8 adapter with the shape that load_adapter expects."""
    from peft import LoraConfig, get_peft_model
    from transformers import Qwen3_5ForCausalLM, Qwen3_5ForConditionalGeneration

    full = Qwen3_5ForConditionalGeneration.from_pretrained(
        BASE, revision=REVISION, dtype=torch.float32, device_map={"": torch.cuda.current_device()},
        attn_implementation="sdpa")
    with torch.device("meta"):
        model = Qwen3_5ForCausalLM(full.config.text_config)
    model.model, model.lm_head = full.model.language_model, full.lm_head
    model.generation_config = full.generation_config
    model = get_peft_model(model, LoraConfig(task_type="CAUSAL_LM", r=8, lora_alpha=16, lora_dropout=0,
                                             target_modules=["q_proj", "v_proj", "in_proj_qkv"], revision=REVISION))
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    return model


def completion_loss(model, prompt, target):
    """Average over the target tokens of one row, so a long list weighs as much as a short one."""
    ids = torch.tensor([prompt + target], device=model.device)
    hidden = model.base_model.model.model(input_ids=ids, use_cache=False).last_hidden_state[0, len(prompt) - 1:-1]
    head, labels = model.get_output_embeddings(), ids[0, len(prompt):]

    def block(states, gold):
        return torch.nn.functional.cross_entropy(head(states).float(), gold, reduction="sum")

    parts = zip(hidden.split(CHUNK), labels.split(CHUNK), strict=True)
    return sum(checkpoint(block, *part, use_reentrant=False) for part in parts) / len(target)


def longest_that_fits(model, rows):
    """Try a backward pass on the longest rows first, before any training time is spent."""
    model.train()
    for prompt, target in sorted(rows, key=lambda r: -len(r[0]) - len(r[1])):
        try:
            completion_loss(model, prompt, target).backward()
            fits = True
        except torch.cuda.OutOfMemoryError:
            fits = False
        model.zero_grad(set_to_none=True)
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
        if fits:
            return len(prompt) + len(target)
    raise RuntimeError("No row fits in memory")


def reduce(tensor, op=None):
    if dist.is_initialized():
        dist.all_reduce(tensor, op=op or dist.ReduceOp.SUM)
    return tensor


def train(model, rows, dev, output, *, epochs, lr, batch_size, rank=0, world=1):
    say = print if rank == 0 else lambda *a, **k: None
    limit = int(reduce(torch.tensor(longest_that_fits(model, rows), device=model.device),
                       dist.ReduceOp.MIN if world > 1 else None))
    kept = [r for r in rows if len(r[0]) + len(r[1]) <= limit]
    say("Longest row", limit, "tokens. Dropped", len(rows) - len(kept), "rows", flush=True)
    weights = [p for p in model.parameters() if p.requires_grad]
    steps = math.ceil(len(kept) / batch_size) * epochs
    optimizer = torch.optim.AdamW(weights, lr=lr)
    warmup = max(1, steps // 20)
    schedule = torch.optim.lr_scheduler.LambdaLR(optimizer, lambda s: min(
        (s + 1) / warmup, .5 + .5 * math.cos(math.pi * min(1, max(0, s - warmup) / max(1, steps - warmup)))))
    report = dict(base=BASE, revision=REVISION, seed=SEED, epochs=epochs, lr=lr, batch_size=batch_size, gpus=world,
                  parameters=sum(p.numel() for p in weights), rows=len(kept), dropped=len(rows) - len(kept),
                  max_tokens=limit, losses=[], validation=[])
    start = perf_counter()
    for epoch in range(1, epochs + 1):
        model.train()
        order = random.Random(SEED + epoch).sample(kept, len(kept))
        for offset in range(0, len(order), batch_size):
            batch = sorted(order[offset:offset + batch_size], key=lambda r: len(r[0]) + len(r[1]))
            total = torch.zeros((), device=model.device)
            for prompt, target in batch[rank::world]:
                loss = completion_loss(model, prompt, target) / len(batch)
                loss.backward()
                total += loss.detach()
            for weight in weights:
                weight.grad = torch.zeros_like(weight) if weight.grad is None else weight.grad
                reduce(weight.grad)
            norm = torch.nn.utils.clip_grad_norm_(weights, 1.)
            if not torch.isfinite(norm):
                raise RuntimeError(f"Gradient is not finite at step {len(report['losses']) + 1}")
            optimizer.step()
            schedule.step()
            optimizer.zero_grad(set_to_none=True)
            report["losses"].append(round(float(reduce(total)), 5))
            if len(report["losses"]) % 10 == 0:
                say("Step", len(report["losses"]), "/", steps, "loss", sum(report["losses"][-10:]) / 10,
                    round((perf_counter() - start) / 60, 1), "min", flush=True)
        model.eval()
        with torch.no_grad():
            total = sum((completion_loss(model, *r) for r in dev[rank::world]), torch.zeros((), device=model.device))
        report["validation"].append(round(float(reduce(total)) / len(dev), 5))
        say("Epoch", epoch, "validation loss", report["validation"][-1], flush=True)
        if rank == 0:
            model.save_pretrained(output / f"epoch-{epoch}", safe_serialization=True)
            report["minutes"] = round((perf_counter() - start) / 60, 1)
            (output / "run.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
    return report


def main():
    from transformers import AutoTokenizer, set_seed

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, required=True, help="Folder with train.jsonl and validation.jsonl")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--lr", type=float, default=1e-4)
    parser.add_argument("--batch-size", type=int, default=8, help="Rows per update, over all GPUs")
    args = parser.parse_args()
    rank, world = int(os.getenv("LOCAL_RANK", "0")), int(os.getenv("WORLD_SIZE", "1"))
    torch.cuda.set_device(rank)
    if world > 1:
        dist.init_process_group("nccl")
    set_seed(SEED)  # Both processes start from the same adapter weights.
    args.output.mkdir(parents=True, exist_ok=True)
    tokenizer = AutoTokenizer.from_pretrained(BASE, revision=REVISION)
    rows, dev = (read_rows(args.data / f"{name}.jsonl", tokenizer) for name in ("train", "validation"))
    train(load_model(), rows, dev, args.output, epochs=args.epochs, lr=args.lr, batch_size=args.batch_size,
          rank=rank, world=world)
    if world > 1:
        dist.destroy_process_group()


if __name__ == "__main__":
    main()

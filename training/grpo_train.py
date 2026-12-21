"""GRPO on top of the SFT adapter with the verifiable reward in rewards.py.

    python training/grpo_train.py --data data/sft/version-list-v1 \
        --adapter artifacts/sft/qwen3-4b-version-v1 --output artifacts/rl/qwen3-4b-version-v1

Gold comes from NVD CPE rules and evidence_map from the prompt itself.
Start with a short run and check reward variation and gradients in training_signal.json.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from training.p0_reward import facts, p0_reward
from training.rewards import grpo_reward

MODEL = "Qwen/Qwen3-4B-Instruct-2507"


def load_prompts(path: Path, limit: int | None, *, p0: bool = False) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        meta = row["metadata"]
        messages = row["messages"]
        target = json.loads(messages[2]["content"]) if len(messages) > 2 else {}
        example = {
            "prompt": messages[:2],
            "gold_affected": meta["gold_affected"],
            "gold_asserted": target.get("asserted_cves", meta["gold_affected"]),
            "evidence_map": json.dumps(meta["evidence_map"]),
        }
        if p0:
            example["correction_facts"] = json.dumps(facts(row))
        rows.append(example)
    return rows[:limit] if limit else rows


def parse_args() -> tuple[argparse.ArgumentParser, argparse.Namespace]:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--reward", choices=("original", "p0"), default="original")
    parser.add_argument(
        "--train-file", default="train.jsonl", help="Training split inside --data, e.g. varied.jsonl"
    )
    parser.add_argument("--adapter", type=Path, required=True, help="SFT LoRA adapter directory")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--model", default=MODEL)
    parser.add_argument("--generations", type=int, default=4)
    parser.add_argument(
        "--batch-size", type=int, help="Per-device training batch size. Defaults to --generations."
    )
    parser.add_argument(
        "--temperature", type=float, default=0.8, help="Sampling temperature for GRPO completions"
    )
    parser.add_argument("--max-completion", type=int, default=1024)
    parser.add_argument("--max-prompt-length", type=int, default=5120)
    parser.add_argument("--max-steps", type=int, default=200)
    parser.add_argument("--gradient-accumulation", type=int, default=8)
    parser.add_argument(
        "--precision",
        choices=("fp16", "bf16"),
        default=os.getenv("NETVULN_GPU_PRECISION") or "fp16",
        help="Override NETVULN_GPU_PRECISION (default: fp16)",
    )
    parser.add_argument("--lr", type=float, default=5e-6)
    parser.add_argument("--limit", type=int, help="Use only the first N prompts")
    args = parser.parse_args()
    if args.precision not in {"fp16", "bf16"}:
        parser.error("NETVULN_GPU_PRECISION must be fp16 or bf16")
    if args.temperature <= 0 or args.generations < 2 or (args.batch_size is not None and args.batch_size < 1):
        parser.error("Use a positive temperature and batch size and at least two generations")

    return parser, args


def write_training_signal(history: list[dict], output: Path) -> None:
    """Summarize whether training logged useful reward variation and finite gradients."""
    steps = [row for row in history if "frac_reward_zero_std" in row]
    gradient_norms = [row["grad_norm"] for row in steps if row.get("grad_norm") is not None]
    signal = {
        "steps_logged": len(steps),
        "steps_with_varied_rewards": sum(row["frac_reward_zero_std"] < 1.0 for row in steps),
        "steps_reporting_gradient_norm": len(gradient_norms),
        "steps_with_nonzero_gradient": sum(0 < norm < float("inf") for norm in gradient_norms),
        "mean_truncated_completion_fraction": (
            sum(row["completions/clipped_ratio"] for row in steps) / len(steps) if steps else None
        ),
    }
    (output / "training_signal.json").write_text(json.dumps(signal, indent=2) + "\n", encoding="utf-8")
    print(f"GRPO training signal: {json.dumps(signal)}", flush=True)
    if steps and (
        not signal["steps_with_varied_rewards"]
        or (gradient_norms and not signal["steps_with_nonzero_gradient"])
    ):
        print(
            "GRPO did not log a usable learning signal. Treat this adapter as a training pilot.",
            file=sys.stderr,
        )


def main() -> int:
    parser, args = parse_args()
    import torch
    from datasets import Dataset
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import GRPOConfig, GRPOTrainer

    bf16 = args.precision == "bf16"
    if bf16 and not torch.cuda.is_bf16_supported(including_emulation=False):
        parser.error("bf16 requires native CUDA support. Use --precision fp16 on T4.")
    dtype = torch.bfloat16 if bf16 else torch.float16
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    base = AutoModelForCausalLM.from_pretrained(
        args.model,
        device_map="auto",
        torch_dtype=dtype,
        quantization_config=BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=dtype,
        ),
    )
    model = PeftModel.from_pretrained(base, args.adapter, is_trainable=True)
    config = GRPOConfig(
        output_dir=str(args.output),
        learning_rate=args.lr,
        max_steps=args.max_steps,
        per_device_train_batch_size=args.batch_size or args.generations,
        gradient_accumulation_steps=args.gradient_accumulation,
        max_prompt_length=args.max_prompt_length,
        num_generations=args.generations,
        max_completion_length=args.max_completion,
        temperature=args.temperature,
        mask_truncated_completions=True,
        beta=0.0,
        gradient_checkpointing=True,
        fp16=not bf16,
        bf16=bf16,
        logging_steps=1,
        save_steps=50,
        save_total_limit=2,
        report_to="none",
        seed=7,
    )
    use_p0 = args.reward == "p0"
    trainer = GRPOTrainer(
        model=model,
        reward_funcs=[p0_reward if use_p0 else grpo_reward],
        args=config,
        processing_class=tokenizer,
        train_dataset=Dataset.from_list(load_prompts(args.data / args.train_file, args.limit, p0=use_p0)),
    )
    trainer.train()
    trainer.save_model(str(args.output))
    trainer.save_state()
    write_training_signal(trainer.state.log_history, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

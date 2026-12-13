"""GRPO on top of the SFT adapter with the verifiable reward in rewards.py.

    python training/grpo_train.py --data data/sft/version-list-v1 \
        --adapter artifacts/sft/qwen3-4b-version-v1 --output artifacts/rl/qwen3-4b-version-v1

No human reference is needed: gold_affected comes from NVD CPE rules and
evidence_map from the prompt itself. Start with --max-steps 100 and read the
logged reward components before committing to a long run.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from training.rewards import grpo_reward  # noqa: E402

MODEL = "Qwen/Qwen3-4B-Instruct-2507"


def load_prompts(path: Path, limit: int | None) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        meta = row["metadata"]
        rows.append({"prompt": row["messages"][:2], "gold_affected": meta["gold_affected"],
                     "evidence_map": json.dumps(meta["evidence_map"])})
    return rows[:limit] if limit else rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--adapter", type=Path, required=True, help="SFT LoRA adapter directory")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--model", default=MODEL)
    parser.add_argument("--generations", type=int, default=4)
    parser.add_argument("--max-completion", type=int, default=1024)
    parser.add_argument("--max-prompt-length", type=int, default=5120)
    parser.add_argument("--max-steps", type=int, default=200)
    parser.add_argument("--gradient-accumulation", type=int, default=8)
    parser.add_argument("--lr", type=float, default=5e-6)
    parser.add_argument("--limit", type=int, help="Use only the first N prompts")
    args = parser.parse_args()

    import torch
    from datasets import Dataset
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import GRPOConfig, GRPOTrainer

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    base = AutoModelForCausalLM.from_pretrained(
        args.model, device_map="auto", torch_dtype=torch.float16,
        quantization_config=BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.float16))
    model = PeftModel.from_pretrained(base, args.adapter, is_trainable=True)
    config = GRPOConfig(
        output_dir=str(args.output), learning_rate=args.lr, max_steps=args.max_steps,
        per_device_train_batch_size=args.generations, gradient_accumulation_steps=args.gradient_accumulation,
        max_prompt_length=args.max_prompt_length,
        num_generations=args.generations, max_completion_length=args.max_completion,
        temperature=0.8, beta=0.0, gradient_checkpointing=True, fp16=True, bf16=False,
        logging_steps=2, save_steps=50, save_total_limit=2, report_to="none", seed=7)
    trainer = GRPOTrainer(
        model=model, reward_funcs=[grpo_reward], args=config, processing_class=tokenizer,
        train_dataset=Dataset.from_list(load_prompts(args.data / "train.jsonl", args.limit)))
    trainer.train()
    trainer.save_model(str(args.output))
    trainer.save_state()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

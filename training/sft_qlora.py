"""QLoRA SFT of Qwen3-4B-Instruct-2507 on the version-list rows (single T4, fp16).

    pip install "trl>=0.20" peft bitsandbytes accelerate datasets
    python training/sft_qlora.py --data data/sft/version-list-v1 --output artifacts/sft/qwen3-4b-version-v1

Loss is computed on the assistant JSON only (prompt/completion format).
Merge for Ollama/benchmarks: see merge() at the bottom or `--merge`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

MODEL = "Qwen/Qwen3-4B-Instruct-2507"


def load_pairs(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            system, user, assistant = json.loads(line)["messages"]
            rows.append({"prompt": [system, user], "completion": [assistant]})
    return rows


def merge(adapter: Path, output: Path, base: str = MODEL) -> None:
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    model = AutoModelForCausalLM.from_pretrained(base, torch_dtype=torch.float16, device_map="cpu")
    PeftModel.from_pretrained(model, adapter).merge_and_unload().save_pretrained(output, safe_serialization=True)
    AutoTokenizer.from_pretrained(base).save_pretrained(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, required=True, help="Directory with train.jsonl and validation.jsonl")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--model", default=MODEL)
    parser.add_argument("--epochs", type=float, default=2)
    parser.add_argument("--lr", type=float, default=1e-4)
    parser.add_argument("--max-length", type=int, default=5120)
    parser.add_argument("--rank", type=int, default=16)
    parser.add_argument("--merge", action="store_true", help="Also write merged fp16 weights to <output>-merged")
    args = parser.parse_args()

    import torch
    from datasets import Dataset
    from peft import LoraConfig
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import SFTConfig, SFTTrainer

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForCausalLM.from_pretrained(
        args.model, device_map="auto", torch_dtype=torch.float16,
        quantization_config=BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.float16),  # T4 has no bf16
        attn_implementation="sdpa")
    config = SFTConfig(
        output_dir=str(args.output), num_train_epochs=args.epochs, learning_rate=args.lr,
        per_device_train_batch_size=1, per_device_eval_batch_size=1, gradient_accumulation_steps=16,
        gradient_checkpointing=True, fp16=True, bf16=False, max_length=args.max_length,
        lr_scheduler_type="cosine", warmup_ratio=0.05, logging_steps=5,
        eval_strategy="steps", eval_steps=50, save_strategy="steps", save_steps=50, save_total_limit=2,
        completion_only_loss=True, report_to="none", seed=7)
    trainer = SFTTrainer(
        model=model, args=config, processing_class=tokenizer,
        train_dataset=Dataset.from_list(load_pairs(args.data / "train.jsonl")),
        eval_dataset=Dataset.from_list(load_pairs(args.data / "validation.jsonl")),
        peft_config=LoraConfig(r=args.rank, lora_alpha=2 * args.rank, lora_dropout=0.05, task_type="CAUSAL_LM",
                               target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]))
    trainer.train()
    trainer.save_model(str(args.output))
    trainer.save_state()
    if args.merge:
        del trainer, model
        torch.cuda.empty_cache()
        merge(args.output, Path(f"{args.output}-merged"), args.model)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

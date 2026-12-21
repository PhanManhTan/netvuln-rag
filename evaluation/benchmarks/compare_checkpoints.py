"""Compare Qwen base and existing LoRA adapters on the frozen Version Gold suite."""

from __future__ import annotations

import argparse
import json
import os
from hashlib import file_digest
from pathlib import Path
from time import perf_counter

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, TextStreamer

from evaluation.lab_dataset import read_jsonl
from evaluation.version_benchmark import main as benchmark


STAGES = ("base", "sft", "rl")


class FirstTextClock(TextStreamer):
    def __init__(self, tokenizer) -> None:
        super().__init__(tokenizer, skip_prompt=True, skip_special_tokens=True)
        self.started = perf_counter()
        self.seconds = None

    def on_finalized_text(self, text: str, stream_end: bool = False) -> None:
        if text and self.seconds is None:
            self.seconds = perf_counter() - self.started


class LocalGeneration:
    def __init__(self, model, tokenizer, model_id: str, max_new_tokens: int) -> None:
        self.model = model
        self.tokenizer = tokenizer
        self.model_id = model_id
        self.max_new_tokens = max_new_tokens
        self.last_generation = None

    def model_name(self) -> str:
        return self.model_id

    @torch.inference_mode()
    def generate(self, system: str, user: str, provider: str | None = None) -> str:
        self.last_generation = None
        streamer = FirstTextClock(self.tokenizer)
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        inputs = self.tokenizer.apply_chat_template(
            messages, add_generation_prompt=True, tokenize=True, return_tensors="pt", return_dict=True,
        ).to(self.model.device)
        sequence = self.model.generate(
            **inputs, streamer=streamer, do_sample=False, max_new_tokens=self.max_new_tokens,
        )
        prompt_tokens = inputs.input_ids.shape[-1]
        answer = sequence[0, prompt_tokens:].tolist()
        eos = self.model.generation_config.eos_token_id
        eos_ids = eos if isinstance(eos, list) else [eos]
        self.last_generation = {
            "prompt_tokens": prompt_tokens,
            "generated_tokens": len(answer),
            "ttft_seconds": streamer.seconds,
            "finish_reason": "stop" if answer and answer[-1] in eos_ids else "length",
        }
        return self.tokenizer.decode(answer, skip_special_tokens=True).strip()


def summarize_stage(folder: Path, expected_ids: list[str]) -> dict:
    report = json.loads((folder / "report.json").read_bytes())
    rows = read_jsonl(folder / "hybrid_cpe.jsonl")
    if [row["id"] for row in rows] != expected_ids:
        raise ValueError(f"Checkpoint run is missing questions or changed their order: {folder}")
    score = report["modes"]["hybrid_cpe"]["summary"]
    usage = report["llm_usage"]["hybrid_cpe"]
    return {
        "stage": report["manifest"]["model_stage"],
        "questions": len(rows),
        "exact_cve_sets": score["cve_set_exact_questions"],
        "eligible_cve_sets": score["cve_set_questions_eligible"],
        "answer_errors": sum(row["status"] == "error" or bool(row.get("output_error")) for row in rows),
        "length_limited_calls": usage["finish_reasons"].get("length", 0),
        "macro_f1": score["end_to_end_macro_cve"]["f1"],
        "macro_recall": score["end_to_end_macro_cve"]["recall"],
        "citation_precision": score["citation_precision"]["precision"],
        "mean_ttft_seconds": usage["average_ttft_seconds"],
        "mean_tpot_seconds": usage["average_tpot_seconds"],
        "mean_generation_seconds": usage["average_request_latency_seconds"],
        "input_tokens": usage["input_tokens"],
        "output_tokens": usage["output_tokens"],
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--revision", help="Hugging Face commit for the base model and tokenizer")
    parser.add_argument("--adapters", type=Path, help="Directory containing the sft and rl adapter folders")
    parser.add_argument("--stages", nargs="+", choices=STAGES, default=STAGES)
    parser.add_argument("--kb", type=Path, required=True)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--embedding-path", type=Path, required=True)
    parser.add_argument("--embedding-device", default="cpu")
    parser.add_argument("--precision", choices=("fp16", "bf16"), default=os.getenv("NETVULN_GPU_PRECISION") or "fp16",
                        help="Override NETVULN_GPU_PRECISION (default: fp16)")
    parser.add_argument("--quantization", choices=("nf4", "none"), default="nf4",
                        help="Use unquantized weights with 'none' when GPU memory allows")
    parser.add_argument("--context-chars", type=int, required=True)
    parser.add_argument("--max-new-tokens", type=int, required=True)
    parser.add_argument("--compact-version-list", action="store_true", help="Generate only source labels for version lists")
    parser.add_argument("--top-k", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.precision not in {"fp16", "bf16"}:
        parser.error("NETVULN_GPU_PRECISION must be fp16 or bf16")
    if min(args.context_chars, args.max_new_tokens, args.top_k) < 1:
        parser.error("Context budget, output budget and top-k must be positive")
    stages = [stage for stage in STAGES if stage in args.stages]
    adapter_sha256 = {}
    for stage in stages:
        if stage == "base":
            continue
        if args.adapters is None:
            parser.error(f"{stage} needs --adapters")
        adapter = args.adapters / stage
        weights = next((p for p in (adapter / "adapter_model.safetensors", adapter / "adapter_model.bin") if p.is_file()), None)
        if weights is None or not (adapter / "adapter_config.json").is_file():
            parser.error(f"Incomplete {stage} adapter at {adapter}")
        with weights.open("rb") as file:
            adapter_sha256[stage] = file_digest(file, "sha256").hexdigest()
    if args.out.exists():
        parser.error(f"Choose a new output directory: {args.out}")
    if not torch.cuda.is_available():
        parser.error("A CUDA GPU is required for the checkpoint benchmark")
    bf16 = args.precision == "bf16"
    if bf16 and not torch.cuda.is_bf16_supported(including_emulation=False):
        parser.error("bf16 requires native CUDA support. Use --precision fp16 on T4.")
    dtype = torch.bfloat16 if bf16 else torch.float16
    quantization = None
    if args.quantization == "nf4":
        quantization = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=dtype,
        )

    expected_ids = [row["id"] for row in read_jsonl(args.snapshot / "questions.jsonl")]
    tokenizer = AutoTokenizer.from_pretrained(args.model, revision=args.revision)
    model = AutoModelForCausalLM.from_pretrained(
        args.model, revision=args.revision, device_map={"": 0}, torch_dtype=dtype,
        quantization_config=quantization,
    ).eval()
    benchmark_args = [
        "--kb", str(args.kb), "--snapshot", str(args.snapshot), "--embedding-path", str(args.embedding_path),
        "--embedding-device", args.embedding_device, "--modes", "hybrid_cpe", "--interval", "0",
        "--context-chars", str(args.context_chars), "--top-k", str(args.top_k),
    ]
    if args.compact_version_list:
        benchmark_args.append("--compact-version-list")
    args.out.mkdir(parents=True, exist_ok=False)
    generation = LocalGeneration(model, tokenizer, args.model, args.max_new_tokens)
    comparison = []
    adapted = None
    for stage in stages:
        if stage != "base":
            from peft import PeftModel

            adapter_path = args.adapters / stage
            if adapted is None:
                adapted = PeftModel.from_pretrained(model, adapter_path, adapter_name=stage).eval()
            else:
                adapted.load_adapter(adapter_path, adapter_name=stage)
            adapted.set_adapter(stage)
            generation.model = adapted
        folder = args.out / stage
        benchmark([*benchmark_args, "--model-stage", stage, "--out", str(folder)], generation_client=generation)
        comparison.append(summarize_stage(folder, expected_ids))

    result = {
        "model": args.model, "model_revision": args.revision, "gpu": torch.cuda.get_device_name(0),
        "precision": args.precision, "quantization": args.quantization, "embedding_device": args.embedding_device,
        "evaluation_mode": "hybrid_cpe", "context_chars": args.context_chars, "max_new_tokens": args.max_new_tokens,
        "version_list_output": "source_labels" if args.compact_version_list else "full_envelope",
        "adapter_weights_sha256": adapter_sha256, "comparison": comparison,
    }
    if "rl" in stages:
        signal_path = args.adapters / "rl" / "training_signal.json"
        result["grpo_signal"] = json.loads(signal_path.read_bytes()) if signal_path.is_file() else None
    (args.out / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

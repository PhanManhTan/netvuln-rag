"""Prepare an anonymized, private Kaggle generation job and score its output locally."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

from evaluation.benchmarks.network_comparison import RunLLM, load_dataset, run_comparison


DATASET = "aws-20261218"
MODEL = "Qwen/Qwen3-4B-Instruct-2507"
REVISION = "cdbee75f17c01a7cc42f958dc650907174af0554"
MAX_TOKENS = 512


def encoded(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class KaggleGeneration(RunLLM):
    def __init__(self, settings, aliases, private_values, jobs, replies=None) -> None:
        super().__init__(settings, allow_remote=False)
        self.aliases = aliases
        self.private_values = private_values
        self.jobs = jobs
        self.replies = replies
        self.device_names = re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, aliases)) + r")(?![\w-])")

    def generate(self, system_prompt, user_prompt, provider=None):
        self.attempted += 1
        question, separator, evidence = user_prompt.partition("\n\nEvidence:\n")
        if not separator:
            raise ValueError("The benchmark prompt format changed")
        question = self.device_names.sub(lambda m: self.aliases[m.group()], question)
        evidence = re.sub(r"\A(Collector inventory: )([A-Z0-9-]+)( is running )",
                          lambda m: m[1] + self.aliases[m[2]] + m[3], evidence)
        messages = [{"role": "system", "content": system_prompt}, {"role": "user", "content": question + separator + evidence}]
        if any(value in encoded(messages) for value in self.private_values):
            raise ValueError("A raw inventory identifier appears in a generation prompt")
        key = sha256(encoded(messages).encode()).hexdigest()
        if self.replies is None:
            self.jobs[key] = messages
            self.skipped += 1
            raise RuntimeError("Prompt captured for private Kaggle inference")
        reply = self.replies.get(key)
        if not reply:
            raise RuntimeError("Kaggle did not produce an answer for this prompt")
        self.completed += 1
        for device, alias in self.aliases.items():
            reply = reply.replace(alias, device)
        return reply


def notebook_code(jobs):
    return f'''import json
from pathlib import Path
from time import perf_counter
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

model_id = {MODEL!r}
revision = {REVISION!r}
jobs = json.loads({encoded(jobs)!r})
assert torch.cuda.is_available(), 'A Kaggle GPU is required'
torch.manual_seed(7)
tokenizer = AutoTokenizer.from_pretrained(model_id, revision=revision, token=False)
model = AutoModelForCausalLM.from_pretrained(model_id, revision=revision, token=False,
    dtype=torch.float16, device_map={{'': 0}}, use_safetensors=True, attn_implementation='sdpa').eval()
answers = {{}}
times = {{}}
with torch.inference_mode():
    for key, messages in jobs.items():
        prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
        inputs = tokenizer(prompt, add_special_tokens=False, return_tensors='pt').to(model.device)
        torch.cuda.synchronize()
        start = perf_counter()
        output = model.generate(**inputs, do_sample=False, max_new_tokens={MAX_TOKENS})
        torch.cuda.synchronize()
        answer = tokenizer.decode(output[0][inputs['input_ids'].shape[1]:], skip_special_tokens=True).strip()
        answers[key] = answer
        times[key] = round(perf_counter() - start, 4)
        print('Completed', len(answers), 'of', len(jobs), flush=True)
result = {{'model': model_id, 'revision': revision, 'answers': answers, 'seconds': times}}
Path('/kaggle/working/network-generation.json').write_text(json.dumps(result, ensure_ascii=False), encoding='utf-8')
'''


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="Local staging directory")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--prepare", metavar="KAGGLE_OWNER")
    modes.add_argument("--replay", type=Path, metavar="KAGGLE_OUTPUT_JSON")
    args = parser.parse_args()
    dataset = load_dataset(DATASET)
    assert dataset.inventory is not None
    aliases = {item: f"BENCH-NODE-{index:02}" for index, item in enumerate(dataset.manifest["devices"], 1)}
    private_values = sorted({value for item in dataset.inventory.snapshots
                             for value in (item.management_ip, item.boot_id) if value})
    jobs = {}
    metadata = {"provider": "kaggle_hf", "model": MODEL, "model_revision": REVISION,
                "generation_access": "private_kaggle", "max_output_tokens": MAX_TOKENS,
                "sampling": {"do_sample": False, "seed": 7}}
    if args.prepare:
        if not re.fullmatch(r"[a-z0-9-]+", args.prepare):
            parser.error("Invalid Kaggle owner")
        launch = args.out / "launch"
        launch.mkdir(parents=True, exist_ok=False)
        captured = run_comparison(DATASET, llm_factory=lambda settings: KaggleGeneration(settings, aliases, private_values, jobs),
                                  generation_metadata={**metadata, "generation_access": "capture_only"})
        if captured["generation_calls"]["attempted"] != captured["generation_calls"]["skipped"] or not jobs:
            raise RuntimeError("One or more generation prompts could not be captured safely")
        code = notebook_code(jobs)
        compile(code, "kaggle-generation", "exec")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        slug = f"netvuln-aws-rag-generation-{stamp}"
        cells = [
            {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
             "source": ['%pip install -q "transformers==5.27.1" "accelerate>=1.3,<2"']},
            {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [], "source": code.splitlines(keepends=True)},
        ]
        notebook = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}},
                    "nbformat": 4, "nbformat_minor": 4}
        (launch / "benchmark.ipynb").write_text(encoded(notebook), encoding="utf-8")
        kernel = {"id": f"{args.prepare}/{slug}", "title": slug.replace("-", " "), "code_file": "benchmark.ipynb",
                  "language": "python", "kernel_type": "notebook", "is_private": True, "enable_gpu": True,
                  "enable_internet": True, "dataset_sources": [], "kernel_sources": [], "model_sources": [], "competition_sources": []}
        (launch / "kernel-metadata.json").write_text(encoded(kernel), encoding="utf-8")
        (args.out / "expected.json").write_text(encoded({"kernel": kernel["id"], "prompt_ids": sorted(jobs)}), encoding="utf-8")
        print(f"Prepared {len(jobs)} anonymized prompts in {launch}. Kernel: {kernel['id']}")
    else:
        expected = json.loads((args.out / "expected.json").read_bytes())
        response = json.loads(args.replay.read_bytes())
        replies = response["answers"]
        if (response["model"] != MODEL or response["revision"] != REVISION
                or sorted(replies) != expected["prompt_ids"] or not all(isinstance(answer, str) and answer.strip() for answer in replies.values())):
            parser.error("Kaggle output does not match the prepared prompts and model revision")
        result = run_comparison(
            DATASET, llm_factory=lambda settings: KaggleGeneration(settings, aliases, private_values, jobs, replies),
            generation_metadata={**metadata, "kernel": expected["kernel"], "output_sha256": sha256(args.replay.read_bytes()).hexdigest()},
        )
        print(encoded({"run_id": result["run_id"], "generation_calls": result["generation_calls"], "summary": result["summary"]}))


if __name__ == "__main__":
    main()

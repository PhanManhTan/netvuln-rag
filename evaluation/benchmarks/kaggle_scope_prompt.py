"""Run the prompt-only scope router on Kaggle using synthetic held-out inputs."""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from time import monotonic, sleep

from collector.models import CollectorInventory
from config.settings import PROJECT_ROOT
from evaluation.benchmarks.scope_model_comparison import evaluate
from rag.query_routing import SCOPE_PROMPT, QueryTarget, scope_payload


MODEL = "Qwen/Qwen3.5-2B"
REVISION = "15852e8c16360a2fea060d615a32b45270f8a8fc"


def encode(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def test_rows(data: Path) -> list[dict]:
    with data.open(encoding="utf-8-sig", newline="") as file:
        rows = [row for row in csv.DictReader(file) if row["split"] == "test"]
    if not rows or any(row["inventory_source"] != "synthetic" for row in rows):
        raise ValueError("The Kaggle benchmark requires an entirely synthetic test split")
    if len({row["sample_id"] for row in rows}) != len(rows):
        raise ValueError("Duplicate test sample IDs")
    return rows


def prompts(rows):
    return [{"id": row["sample_id"], "user": encode(scope_payload(
        row["input_question"], CollectorInventory.model_validate_json(row["input_collector_snapshot"]),
    ))} for row in rows]


def notebook_source(items, fingerprint):
    return f'''import json
from pathlib import Path
from time import perf_counter

import torch
from transformers import AutoModelForImageTextToText, AutoTokenizer

model_id = {MODEL!r}
revision = {REVISION!r}
system = {SCOPE_PROMPT!r}
items = json.loads({encode(items)!r})
assert torch.cuda.is_available(), 'A GPU accelerator is required.'
tokenizer = AutoTokenizer.from_pretrained(model_id, revision=revision, token=False, padding_side='left')
if tokenizer.pad_token_id is None:
    tokenizer.pad_token_id = tokenizer.eos_token_id
model = AutoModelForImageTextToText.from_pretrained(model_id, revision=revision, token=False,
    dtype=torch.float16, device_map={{'': 0}}, use_safetensors=True, attn_implementation='sdpa').eval()
torch.manual_seed(7)
out = Path('/kaggle/working/scope-predictions.jsonl')
with out.open('w', encoding='utf-8') as stream, torch.inference_mode():
    for start in range(0, len(items), 8):
        batch_items = items[start:start + 8]
        texts = [tokenizer.apply_chat_template([{{'role':'system','content':system}},
                 {{'role':'user','content':item['user']}}], tokenize=False, add_generation_prompt=True,
                 enable_thinking=False) for item in batch_items]
        batch = tokenizer(texts, padding=True, add_special_tokens=False, return_tensors='pt').to(model.device)
        torch.cuda.synchronize()
        begin = perf_counter()
        generated = model.generate(**batch, do_sample=False, max_new_tokens=256,
                                   pad_token_id=tokenizer.pad_token_id)
        torch.cuda.synchronize()
        seconds = (perf_counter() - begin) / len(batch_items)
        answers = tokenizer.batch_decode(generated[:, batch['input_ids'].shape[1]:], skip_special_tokens=True)
        for item, answer in zip(batch_items, answers, strict=True):
            stream.write(json.dumps({{'id': item['id'], 'output': answer.strip(), 'seconds': seconds}}, ensure_ascii=False) + '\\n')
        stream.flush()
        print('Completed', start + len(batch_items), 'of', len(items), flush=True)
Path('/kaggle/working/scope-metadata.json').write_text(json.dumps({{'model': model_id, 'revision': revision,
    'prompt_sha256': {fingerprint!r}, 'count': len(items), 'max_new_tokens': 256}}), encoding='utf-8')
'''


def prepare(rows, owner: str, output: Path, *, archive: bool = False) -> None:
    if not re.fullmatch(r"[a-z0-9-]+", owner):
        raise ValueError("Invalid Kaggle owner")
    items = prompts(rows)
    fingerprint = sha256(encode([SCOPE_PROMPT, items]).encode()).hexdigest()
    source = notebook_source(items, fingerprint)
    compile(source, "scope-prompt-kaggle", "exec")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    slug = f"netvuln-scope-prompt-qwen35-2b-{stamp}"
    cells = [
        {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
         "source": ['%pip install -q "transformers==5.27.1" "accelerate>=1.3,<2"']},
        {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [], "source": source.splitlines(keepends=True)},
    ]
    launch = output / "launch"
    launch.mkdir(parents=True, exist_ok=False)
    notebook = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}},
                "nbformat": 4, "nbformat_minor": 4}
    (launch / "benchmark.ipynb").write_text(encode(notebook), encoding="utf-8")
    kernel = {"id": f"{owner}/{slug}", "title": slug.replace("-", " "), "code_file": "benchmark.ipynb",
              "language": "python", "kernel_type": "notebook", "is_private": True, "enable_gpu": True,
              "enable_internet": True, "dataset_sources": [], "kernel_sources": [], "model_sources": [], "competition_sources": []}
    (launch / "kernel-metadata.json").write_text(encode(kernel), encoding="utf-8")
    (output / "expected.json").write_text(encode({"kernel": kernel["id"], "prompt_sha256": fingerprint, "archive": archive}), encoding="utf-8")
    print(kernel["id"])


def archive_result(expected, data: Path, output: Path, predictions: Path) -> Path:
    slug = expected["kernel"].rsplit("/", 1)[-1]
    if not re.fullmatch(r"netvuln-scope-prompt-qwen35-2b-\d{8}-\d{6}", slug):
        raise ValueError("Invalid benchmark slug for result archive")
    files = {name: (predictions / name).read_bytes() for name in ("scope-metadata.json", "scope-predictions.jsonl")}
    files["comparison.json"] = (output / "comparison.json").read_bytes()
    files["expected.json"] = (output / "expected.json").read_bytes()
    files["manifest.json"] = (json.dumps({
        "runner": "evaluation.benchmarks.kaggle_scope_prompt",
        "dataset_sha256": sha256(data.read_bytes()).hexdigest(),
        "split": "test",
        "files_sha256": {name: sha256(value).hexdigest() for name, value in files.items()},
    }, indent=2) + "\n").encode()
    destination = PROJECT_ROOT / "evaluation/results/scope-routing" / slug
    destination.mkdir(parents=True, exist_ok=True)
    for name, value in files.items():
        path = destination / name
        if path.exists():
            if path.read_bytes() != value:
                raise ValueError(f"Saved benchmark result differs: {path}")
        else:
            with path.open("xb") as stream:
                stream.write(value)
    return destination


def score(rows, output: Path, predictions: Path, data: Path, *, archive: bool = False) -> None:
    expected = json.loads((output / "expected.json").read_bytes())
    model = json.loads((predictions / "scope-metadata.json").read_bytes())
    fingerprint = sha256(encode([SCOPE_PROMPT, prompts(rows)]).encode()).hexdigest()
    if (model["model"], model["revision"], model["prompt_sha256"], model["count"]) != (MODEL, REVISION, fingerprint, len(rows)):
        raise ValueError("Kaggle model or prompt hash differs from the held-out test set")
    if expected["prompt_sha256"] != fingerprint:
        raise ValueError("The prepared Kaggle benchmark has different prompts")
    results = [json.loads(line) for line in (predictions / "scope-predictions.jsonl").read_bytes().splitlines()]
    if [row["id"] for row in results] != [row["sample_id"] for row in rows]:
        raise ValueError("Kaggle outputs do not match the expected test case IDs")

    class Replay:
        model = MODEL

        def __init__(self):
            self.responses = iter(results)

        def classify(self, question, inventory):
            return QueryTarget.model_validate_json(next(self.responses)["output"])

    report = evaluate(Replay(), rows)
    report.update({"kernel": expected["kernel"], "model_revision": REVISION, "questions": len(rows),
                   "intent_accuracy": sum(row["expected_route"]["intent"] == (row["actual_route"] or {}).get("intent")
                                          for row in report["rows"]) / len(rows),
                   "mean_seconds": sum(item["seconds"] for item in results) / len(results), "decoding": "prompt_only"})
    (output / "comparison.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if expected.get("archive") or archive:
        print(f"Archived benchmark outputs: {archive_result(expected, data, output, predictions)}")
    print(encode({key: value for key, value in report.items() if key != "rows"}))


def watch(rows, output: Path, data: Path, *, archive: bool) -> None:
    sibling_cli = Path(sys.executable).with_name("kaggle.exe" if sys.platform == "win32" else "kaggle")
    cli = str(sibling_cli) if sibling_cli.is_file() else shutil.which("kaggle")
    if not cli:
        raise RuntimeError("Kaggle CLI is required to watch a notebook")
    expected = json.loads((output / "expected.json").read_bytes())
    kernel = expected["kernel"]
    if not re.fullmatch(r"[a-z0-9-]+/netvuln-scope-prompt-qwen35-2b-\d{8}-\d{6}", kernel):
        raise ValueError("Unexpected Kaggle benchmark ID")
    deadline = monotonic() + 60 * 60
    previous = None
    while monotonic() < deadline:
        report = subprocess.run([cli, "kernels", "status", kernel], check=True, capture_output=True, text=True, timeout=45)
        status = report.stdout.strip()
        match = re.search(r"KernelWorkerStatus\.([A-Z_]+)", status)
        state = match.group(1) if match else None
        if status != previous:
            print(status, flush=True)
            previous = status
        if state == "COMPLETE":
            predictions = output / "output"
            subprocess.run([cli, "kernels", "output", kernel, "-p", str(predictions)], check=True, timeout=120)
            score(rows, output, predictions, data, archive=archive)
            return
        if state and (state == "ERROR" or state.startswith("CANCEL")):
            raise RuntimeError(f"Kaggle did not finish the benchmark: {status}")
        sleep(25)
    raise TimeoutError(f"Kaggle benchmark is still pending after one hour: {kernel}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=Path("data/sft/query-routing-en/synthetic-routing.csv"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--archive", action="store_true", help="Keep verified model outputs in evaluation/results/scope-routing")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", metavar="KAGGLE_OWNER")
    mode.add_argument("--score", type=Path, metavar="KAGGLE_OUTPUT_DIR")
    mode.add_argument("--watch", action="store_true", help="Wait for the prepared Kaggle job and score its outputs")
    args = parser.parse_args()
    rows = test_rows(args.data)
    if args.prepare:
        prepare(rows, args.prepare, args.out, archive=args.archive)
    elif args.watch:
        watch(rows, args.out, args.data, archive=args.archive)
    else:
        score(rows, args.out, args.score, args.data, archive=args.archive)


if __name__ == "__main__":
    main()

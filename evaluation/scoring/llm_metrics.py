"""Export comparable per-question LLM telemetry from native or external JSONL."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from evaluation.lab_dataset import read_jsonl
from evaluation.performance import PROVIDER_TIMING_FIELDS, TOKEN_FIELDS, summarize_performance


OBSERVED_FIELDS = (*TOKEN_FIELDS, *PROVIDER_TIMING_FIELDS, "latency_seconds", "ttft_seconds", "succeeded", "finish_reason")


def summarize_generation(rows: list[dict]) -> dict:
    summary = summarize_performance(rows)
    reasons = Counter(
        request["finish_reason"]
        for row in rows
        for request in row.get("llm_requests", [])
        if isinstance(request.get("finish_reason"), str)
    )
    return {**summary, "finish_reasons": dict(sorted(reasons.items()))}


def normalize_measurements(rows: list[dict]) -> list[dict]:
    """Accept one flat measurement or a list of request attempts per question."""
    normalized = []
    seen = set()
    for row in rows:
        if not row.get("id") or row["id"] in seen:
            raise ValueError(f"Missing or duplicate question ID: {row.get('id')}")
        seen.add(row["id"])
        requests = row.get("llm_requests")
        if requests is not None:
            if not isinstance(requests, list) or any(not isinstance(request, dict) for request in requests):
                raise ValueError(f"Invalid request list for {row['id']}")
        elif any(field in row for field in OBSERVED_FIELDS):
            requests = [{field: row[field] for field in OBSERVED_FIELDS if field in row}]
        measurement = {"id": row["id"], "case_id": row.get("case_id")}
        if requests is not None:
            attempts = []
            for request in requests:
                attempt = dict(request)
                if attempt.get("total_tokens") is None and all(
                    type(attempt.get(key)) is int and attempt[key] >= 0 for key in ("input_tokens", "output_tokens")
                ):
                    attempt["total_tokens"] = attempt["input_tokens"] + attempt["output_tokens"]
                attempts.append(attempt)
            measurement["llm_requests"] = attempts
        normalized.append(measurement)
    return normalized


def export_llm_metrics(rows: list[dict], metadata: dict, output: Path) -> dict:
    normalized = normalize_measurements(rows)
    if not normalized:
        raise ValueError("At least one question measurement is required")
    per_question = []
    for row in normalized:
        usage = summarize_generation([row])
        per_question.append({
            **metadata,
            "question_id": row["id"],
            "case_id": row["case_id"],
            "attempts": usage["attempts"],
            "failed_attempts": usage["failed_attempts"],
            "input_tokens": usage["input_tokens"],
            "output_tokens": usage["output_tokens"],
            "total_tokens": usage["total_tokens"],
            "cached_input_tokens": usage["cached_input_tokens"],
            "llm_wall_seconds": usage["request_latency_seconds"],
            "ttft_seconds": usage["average_ttft_seconds"],
            "tpot_seconds": usage["average_tpot_seconds"],
            "prefill_seconds": usage["average_prefill_seconds"],
            "decode_seconds_per_token": usage["decode_seconds_per_token"],
            "output_tokens_per_second": usage["output_tokens_per_second"],
            "token_measurement_attempts": usage["reported_attempts"]["total_tokens"],
            "latency_measurement_attempts": usage["latency_reported_attempts"],
            "finish_reasons": json.dumps(usage["finish_reasons"], sort_keys=True),
        })
    output.mkdir(parents=True, exist_ok=False)
    report = {"metadata": metadata, "summary": summarize_generation(normalized), "questions": normalized}
    with (output / "llm-metrics.csv").open("x", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(per_question[0]))
        writer.writeheader()
        writer.writerows(per_question)
    (output / "llm-metrics.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    for name in ("run-id", "suite-id", "system", "mode", "model", "model-stage", "tokenizer", "hardware", "latency-scope"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    metadata = {key: value for key, value in vars(args).items() if key not in {"results", "out"}}
    report = export_llm_metrics(read_jsonl(args.results), metadata, args.out)
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()

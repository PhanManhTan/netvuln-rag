"""Compare prompt-only and fine-tuned scope routers on the same held-out questions."""

from __future__ import annotations

import argparse
from collections import Counter
import csv
import json
from pathlib import Path
from statistics import mean
from time import perf_counter

from collector.models import CollectorInventory
from rag.generation.client import LLMClient
from rag.generation.scope import ScopeRouter
from rag.query_routing import QueryTarget


def category(route: QueryTarget) -> str:
    if route.intent != "unknown":
        return "in_scope"
    return "out_of_scope" if route.reason == "out_of_scope" else "clarify"


def evaluate(router: ScopeRouter, rows: list[dict[str, str]]) -> dict:
    items = []
    for row in rows:
        expected = QueryTarget.model_validate_json(row["output_json"])
        inventory = CollectorInventory.model_validate_json(row["input_collector_snapshot"])
        started = perf_counter()
        try:
            actual = router.classify(row["input_question"], inventory)
        except ValueError:
            actual = None
        items.append({
            "sample_id": row["sample_id"],
            "expected": category(expected), "actual": category(actual) if actual is not None else "invalid",
            "exact_route": actual == expected, "seconds": round(perf_counter() - started, 4),
            "expected_route": expected.model_dump(), "actual_route": actual.model_dump() if actual is not None else None,
        })
    totals = Counter(item["expected"] for item in items)
    pairs = Counter((item["expected"], item["actual"]) for item in items)
    labels = ("in_scope", "out_of_scope", "clarify")
    return {
        "model": router.model,
        "scope_accuracy": mean(item["actual"] == item["expected"] for item in items),
        "exact_route_accuracy": mean(item["exact_route"] for item in items),
        "recall": {key: pairs[key, key] / totals[key] for key in labels if totals[key]},
        "confusion": {key: {guess: pairs[key, guess] for guess in (*labels, "invalid")} for key in labels},
        "in_scope_marked_out_of_scope": pairs["in_scope", "out_of_scope"],
        "out_of_scope_marked_in_scope": pairs["out_of_scope", "in_scope"],
        "invalid_responses": sum(item["actual"] == "invalid" for item in items),
        "mean_seconds": mean(item["seconds"] for item in items), "rows": items,
    }


def intent_label(target: QueryTarget) -> str:
    if target.reason in {"missing_version", "out_of_scope"}:
        return "out_of_scope"
    if target.reason:
        return "clarify"
    if target.scope in {"group", "fleet"} or len(target.target_ids) > 1:
        return "multiple"
    return "version" if target.scope == "software_version" else target.scope


def evaluate_intent(router: ScopeRouter, rows: list[dict[str, str]], *, few_shot: bool) -> dict:
    predictions = []
    for row in rows:
        expected = intent_label(QueryTarget.model_validate_json(row["output_json"]))
        inventory = CollectorInventory.model_validate_json(row["input_collector_snapshot"])
        try:
            actual = router.decide(row["input_question"], inventory, None, few_shot=few_shot)
        except ValueError:
            actual = "invalid"
        predictions.append({"id": row["sample_id"], "expected": expected, "actual": actual})
    pairs = Counter((row["expected"], row["actual"]) for row in predictions)
    return {
        "model": router.model, "few_shot": few_shot,
        "action_accuracy": mean(row["actual"] == row["expected"] for row in predictions),
        "invalid_responses": sum(row["actual"] == "invalid" for row in predictions),
        "out_of_scope_accepted": sum(pairs["out_of_scope", action] for action in ("device", "version", "public_cve")),
        "confusion": {f"{a}->{b}": count for (a, b), count in sorted(pairs.items())},
        "rows": predictions,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=Path("data/sft/query-routing-en/synthetic-routing.csv"))
    parser.add_argument("--prompt-model", default="qwen3.5:2b")
    parser.add_argument("--fine-tuned-model", help="Ollama tag for the fine-tuned checkpoint")
    parser.add_argument("--intent-only", action="store_true", help="Compare runtime instruction vs few-shot routing")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if not args.intent_only and not args.fine_tuned_model:
        parser.error("Choose --intent-only or supply --fine-tuned-model for the full route comparison")
    if args.prompt_model == args.fine_tuned_model:
        parser.error("Use different Ollama tags for the base and fine-tuned models.")
    with args.data.open(encoding="utf-8-sig", newline="") as file:
        rows = [row for row in csv.DictReader(file) if row["split"] == "test"]
    if not rows or len({row["sample_id"] for row in rows}) != len(rows):
        parser.error("The test split must contain questions with unique sample IDs.")
    client = LLMClient()
    router = ScopeRouter(client, args.prompt_model)
    results = {"questions": len(rows)}
    if args.intent_only:
        results["instruction"] = evaluate_intent(router, rows, few_shot=False)
        results["few_shot"] = evaluate_intent(router, rows, few_shot=True)
        if args.fine_tuned_model:
            results["fine_tuned"] = evaluate_intent(ScopeRouter(client, args.fine_tuned_model), rows, few_shot=True)
    else:
        results["prompt_only"] = evaluate(router, rows)
        results["fine_tuned"] = evaluate(ScopeRouter(client, args.fine_tuned_model), rows)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as file:
        json.dump(results, file, indent=2, ensure_ascii=False)
        file.write("\n")
    print(args.out)


if __name__ == "__main__":
    main()

"""Measure the existing query parser and device gate on held-out routing data."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime
import json
from pathlib import Path
from statistics import mean
from unittest.mock import patch

from collector.models import CollectorInventory
from config.products import get_product_catalog
from config.settings import get_settings
from evaluation.retrieval_benchmark import write_json, write_jsonl
from evaluation.version_benchmark import DEFAULT_CATALOG
from rag.inventory import is_device_question, select_service
from rag.retrieval.models import QueryIntent
from rag.retrieval.parser import parse_query


def assess(question, payload, catalog, default_product, device_id=None):
    """Use the production parsing and inventory selection rules without a retriever."""
    device_route = device_id is not None or is_device_question(question)
    query = parse_query(question, default_product=None if device_route else default_product, catalog=catalog)
    result = {"intent": "semantic", "scope": None, "target_ids": [], "reason": None,
              "cve_id": query.vulnerability_id, "retrieval_allowed": True}
    if device_route:
        inventory = CollectorInventory.model_validate(payload)
        captured_at = datetime.fromisoformat(payload["captured_at"])
        with patch("rag.inventory.datetime", wraps=datetime) as clock:
            clock.now.return_value = captured_at
            selection = select_service(inventory, question, query.product_id, device_id, max_age=300)
        if selection.status in {"unknown_device", "ambiguous"}:
            reason = "unknown_target" if selection.status == "unknown_device" else "ambiguous_target"
            return {**result, "intent": "unknown", "reason": reason, "cve_id": None, "retrieval_allowed": False}
        return {**result, "intent": "check_cve" if query.vulnerability_id else "lookup_published",
                "scope": "device", "target_ids": list(selection.device_ids), "retrieval_allowed": selection.service is not None}
    if query.needs_filter_clarification:
        return {**result, "intent": "unknown", "reason": "unsupported_filter", "cve_id": None, "retrieval_allowed": False}
    match query.intent:
        case QueryIntent.VULNERABILITY_DETAIL:
            return {**result, "intent": "describe_cve", "scope": "public_cve"}
        case QueryIntent.VULNERABILITY_CHECK:
            return {**result, "intent": "check_cve", "scope": "software_version"}
        case QueryIntent.VERSION_INVENTORY:
            return {**result, "intent": "lookup_published", "scope": "software_version"}
    return result


def score(row, result, mode):
    gold = json.loads(row["output_json"])
    keys = ("intent", "scope", "target_ids", "cve_id", "reason")
    expected = {key: gold[key] for key in keys}
    actual = {key: result[key] for key in keys}
    return {"sample_id": row["sample_id"], "scenario": row["scenario"], "mode": mode,
            "expected": expected, "actual": actual, "exact_route": actual == expected,
            "correct_intent": actual["intent"] == expected["intent"],
            "unknown_allowed_retrieval": expected["intent"] == "unknown" and result["retrieval_allowed"]}


def summarize(rows):
    by_scope = defaultdict(list)
    for row in rows:
        by_scope[row["expected"]["scope"] or "unknown"].append(row)
    return {"questions": len(rows), "intent_accuracy": mean(row["correct_intent"] for row in rows),
            "exact_route_accuracy": mean(row["exact_route"] for row in rows),
            "unknown_allowed_retrieval": sum(row["unknown_allowed_retrieval"] for row in rows),
            "by_scope": {key: {"questions": len(group), "exact_route_accuracy": mean(row["exact_route"] for row in group)}
                         for key, group in sorted(by_scope.items())}}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--data", default=Path("data/sft/query-routing-en/synthetic-routing.csv"), type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    with args.data.open(encoding="utf-8-sig", newline="") as file:
        rows = [row for row in csv.DictReader(file) if row["split"] == "test"]
    catalog = get_product_catalog(DEFAULT_CATALOG.resolve())
    default_product = get_settings().default_product_id
    automatic = []
    explicit = []
    automatic_on_explicit_subset = []
    for row in rows:
        payload = json.loads(row["input_collector_snapshot"])
        question = row["input_question"]
        result = assess(question, payload, catalog, default_product)
        baseline = score(row, result, "auto")
        automatic.append(baseline)
        # An explicit device ID is an existing API option. Use the answer key here
        # only to measure the API when a caller already knows that single ID.
        if baseline["expected"]["scope"] == "device" and len(baseline["expected"]["target_ids"]) == 1:
            device_id = baseline["expected"]["target_ids"][0]
            explicit.append(score(row, assess(question, payload, catalog, default_product, device_id=device_id),
                                  "explicit_device_id"))
            automatic_on_explicit_subset.append(baseline)
    write_jsonl(args.out / "rows.jsonl", automatic + explicit)
    summary = {"automatic_all": summarize(automatic), "automatic_single_device_subset": summarize(automatic_on_explicit_subset),
               "explicit_device_id_subset": summarize(explicit), "cases_by_scenario": dict(Counter(row["scenario"] for row in rows)),
               "explicit_device_selection": "Known-device upper bound on the same subset; not automatic gold-free routing",
               "catalog": str(DEFAULT_CATALOG), "default_product": default_product,
               "scored_fields": ["intent", "scope", "target_ids", "cve_id", "reason"]}
    write_json(args.out / "report.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

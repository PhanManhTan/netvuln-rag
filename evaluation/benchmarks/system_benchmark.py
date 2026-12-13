"""Run the OpenSSH benchmark directly against the RAG application."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import time

from collector.mock_inventory import build_mock_inventory
from config.settings import get_settings
from rag.generation.chatbot import PROMPTS_PATH, RAGChatbot
from rag.generation.client import LLMClient


class PromptProbe:
    """Record whether generation was reached during a preflight."""

    def generate(self, system_prompt, user_prompt, provider=None):
        return json.dumps({
            "verdict": "insufficient_evidence", "answer": "Generation probe only.", "asserted_cves": [],
        })


class RecordGeneration:
    def __init__(self, llm):
        self.llm = llm
        self.calls = 0
        self.evidence_ids = set()
        self.error = None

    def generate(self, system_prompt, user_prompt, provider=None):
        self.calls += 1
        self.evidence_ids.update(re.findall(r"^\[S\d+\]\s+(CVE-\d{4}-\d{4,})", user_prompt, re.MULTILINE))
        try:
            return self.llm.generate(system_prompt, user_prompt, provider)
        except Exception as exc:
            self.error = type(exc).__name__
            raise


def score(expected, body, generated, evidence_ids, probe_only):
    device = body.get("device") or {}
    answer = body.get("answer") or ""
    cve = expected.get("cve")
    version = expected.get("observed_version")
    checks = {"inventory_status_correct": body.get("inventory_status") == expected["inventory_status"]}
    if version:
        checks["observed_device_version_correct"] = (device.get("device_id"), device.get("version")) == (
            expected["device_id"], version,
        )
    if not probe_only:
        if version:
            checks["observed_version_mentioned"] = bool(re.search(
                rf"(?<![\w.]){re.escape(version)}(?![\w.])", answer,
            ))
        if generated:
            checks["structured_reply"] = (
                body.get("answer_format") == "structured" and not body.get("output_error")
            )
        if "verdict" in expected:
            checks["verdict_correct"] = body.get("verdict") == expected["verdict"]
        if cve and body.get("citations"):
            checks["scoped_advisory_cited"] = any(item.get("vulnerability_id") == cve for item in body["citations"])
        elif cve and expected["verdict"] != "insufficient_evidence":
            checks["scoped_advisory_cited"] = False
        if fixed_version := expected.get("fixed_version"):
            checks["fixed_version_mentioned"] = bool(re.search(
                rf"(?<![\w.]){re.escape(fixed_version)}(?![\w.])", answer,
            ))
    if cve:
        checks["scoped_advisory_retrieved"] = cve in evidence_ids
        rule = next((match for match in body.get("matches", []) if match.get("vulnerability_id") == cve), None)
        rule_status = rule.get("status") if rule else None
        if rule_status == "unknown":
            rule_status = "insufficient_evidence"
        checks["structured_verdict_agrees_with_gold"] = rule_status == expected["verdict"]
    if expected["inventory_status"] != "ready":
        checks["clarified_before_generation"] = not generated
    return checks


def run_system_benchmark(cases_path, output, *, llm=None, model_label=None, limit=None):
    data = cases_path.read_bytes()
    cases = [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]
    if limit is not None:
        cases = cases[:limit]
    if not cases or len({case["id"] for case in cases}) != len(cases):
        raise ValueError("Benchmark requires cases with distinct request IDs")

    output.mkdir(parents=True, exist_ok=True)
    probe_only = llm is None
    traced = RecordGeneration(llm or PromptProbe())
    base_settings = get_settings()
    results = []
    with TemporaryDirectory(prefix="system-benchmark-", dir=output.resolve()) as temp:
        snapshot_path = Path(temp) / "mock-inventory.json"
        trial = replace(
            base_settings, collector_url="", collector_snapshot_file=snapshot_path,
            rag_prompts_file=PROMPTS_PATH.with_name("prompts.en.json"),
        )
        chatbot = RAGChatbot(trial, llm=traced)
        with (output / "results.jsonl").open("w", encoding="utf-8") as target:
            for case in cases:
                calls_before = traced.calls
                traced.evidence_ids.clear()
                traced.error = None
                started = time.monotonic()
                case_error = None
                try:
                    inventory = build_mock_inventory(case["inventory"])
                    snapshot_path.write_text(inventory.model_dump_json(), encoding="utf-8")
                    body = chatbot.ask(**case["request"])
                except Exception as exc:
                    body, case_error = {}, type(exc).__name__
                generated = traced.calls != calls_before
                row = {
                    "id": case["id"], "group": case["group"], "scenario": case["scenario"],
                    "request": case["request"], "expected": case["expected"], "case_error": case_error,
                    "model_called": generated, "model_error": traced.error,
                    "seconds": round(time.monotonic() - started, 3),
                    "retrieved_cves": sorted(traced.evidence_ids), "response": body,
                    "checks": score(case["expected"], body, generated, traced.evidence_ids, probe_only),
                }
                results.append(row)
                target.write(json.dumps(row, ensure_ascii=False) + "\n")
                target.flush()
                if len(results) % 10 == 0:
                    print(f"Processed {len(results)}/{len(cases)}", flush=True)

    groups = {}
    for group in sorted({row["group"] for row in results}):
        rows = [row for row in results if row["group"] == group]
        keys = {key for row in rows for key in row["checks"]}
        groups[group] = {
            "requests": len(rows), "scenarios": len({row["scenario"] for row in rows}),
            "completed": sum(row["case_error"] is None for row in rows),
            "model_called": sum(row["model_called"] for row in rows),
            "model_errors": dict(Counter(row["model_error"] for row in rows if row["model_error"])),
            "checks": {key: {"passed": sum(row["checks"].get(key) is True for row in rows),
                             "total": sum(key in row["checks"] for row in rows)} for key in sorted(keys)},
        }
    summary = {"dataset_sha256": sha256(data).hexdigest(), "total_requests": len(results),
               "total_scenarios": len({row["scenario"] for row in results}), "probe_only": probe_only,
               "entry_point": "RAGChatbot.ask",
               "model": model_label, "groups": groups}
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--run-model", action="store_true", help="Use the LLM provider configured in .env")
    args = parser.parse_args()
    llm = LLMClient() if args.run_model else None
    summary = run_system_benchmark(
        args.cases, args.output, llm=llm, model_label=llm.model_name() if llm else None, limit=args.limit,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

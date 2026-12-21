"""Audit the frozen generation suite and the RL v3 rollout logs without training."""

import argparse
from collections import Counter
from itertools import combinations
import json
from pathlib import Path


def read_rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def is_english(row):
    if "language" in row:
        return row["language"] == "en"
    # These are the English templates in generation-suite v3, including quoted NVD excerpts.
    return row["question"].startswith(("Assess ", "Is ", "Does ", "Which ", "Give ", "What "))


def validate(row):
    labels = {item["label"]: item for item in row["evidence"]}
    if len(labels) != len(row["evidence"]):
        yield "duplicate evidence label"
    if row["question"] not in row["prompt"]:
        yield "missing question"
    hosts = {fact["host"] for fact in row["facts"]}
    for host, status, cve, refs in row["gold"]:
        if host not in hosts:
            yield "unknown host"
        if status == "unknown":
            if cve or refs:
                yield "unsupported abstention"
            continue
        if not cve or not refs:
            yield "missing citation"
        for ref in refs:
            item = labels.get(ref)
            if not item or item["cve"] != cve or cve not in item["text"]:
                yield "mismatched citation"
            elif f"[{ref}] " + item["text"] not in row["prompt"]:
                yield "missing evidence in prompt"
            elif item["url"].startswith("https://nvd.nist.gov/vuln/detail/") and not item["url"].endswith("/" + cve):
                yield "mismatched NVD URL"


def audit(rows):
    result = {"rows": len(rows), "duplicate_ids": len(rows) - len({r["id"] for r in rows}),
              "issues": {r["id"]: problems for r in rows if (problems := list(validate(r)))},
              "splits": {}, "overlap": {}}
    sets = {}
    for split in ("train", "dev", "test"):
        group = [r for r in rows if r["split"] == split]
        evidence = [e for r in group for e in r["evidence"]]
        sets[split] = {
            "families": {r["family"] for r in group}, "prompts": {r["prompt"] for r in group},
            "gold": {g[2] for r in group for g in r["gold"] if g[2]},
            "evidence": {e["cve"] for e in evidence},
        }
        result["splits"][split] = {
            "rows": len(group), "families": len(sets[split]["families"]),
            "repeated_prompts": len(group) - len(sets[split]["prompts"]),
            "tasks": Counter(r["task"] for r in group),
            "labels": Counter(g[1] for r in group for g in r["gold"]),
            "mock_rows": sum(any(e["url"] == "about:blank" for e in r["evidence"]) for r in group),
            "evidence_items": len(evidence), "missing_chunk_ids": sum(not e.get("chunk_id") for e in evidence),
        }
    for left, right in combinations(sets, 2):
        a, b = sets[left], sets[right]
        result["overlap"][left + "_" + right] = {
            **{key: len(a[key] & b[key]) for key in a},
            "later_gold_in_earlier_evidence": sorted(b["gold"] & a["evidence"]),
        }
    return result


def run(suite, rl):
    rows = read_rows(suite / "frozen-cases.jsonl")
    mined = read_rows(rl / "mined-train.jsonl")
    pred = read_rows(rl / "predictions.jsonl")
    training = json.loads((rl / "rl-training.json").read_text(encoding="utf-8"))
    metadata = json.loads((rl / "result.json").read_text(encoding="utf-8"))
    report = {"all": audit(rows), "english": audit([r for r in rows if is_english(r)]),
              "mining_candidates": metadata["mining_candidates"], "mined": audit(mined),
              "english_mined": sum(map(is_english, mined)), "chosen_on_dev": metadata["chosen_on_dev"]}
    # Mining adds distractors and permutes labels. Compare the resolved citations.
    def signature(row):
        evidence = {e["label"]: (e["cve"], e["url"]) for e in row["evidence"]}
        return (row["family"], row["question"], row["facts"],
                [(h, status, cve, [evidence.get(label) for label in refs])
                 for h, status, cve, refs in row["gold"]])

    train = {r["id"]: signature(r) for r in rows if r["split"] == "train"}
    report["mined_outside_train"] = [
        r["id"] for r in mined if r["split"] != "train" or train.get(r["id"].split("-", 3)[-1]) != signature(r)
    ]
    sources = {r["id"]: r["evidence"] for r in rows if r["split"] == "train"}
    report["shortened_gold_evidence"] = []
    report["unmatched_gold_evidence"] = []
    for r in mined:
        parent = sources.get(r["id"].split("-", 3)[-1], [])
        labels = {label for g in r["gold"] for label in g[3]}
        for item in r["evidence"]:
            if item["label"] not in labels:
                continue
            originals = [e["text"] for e in parent if (e["cve"], e["url"]) == (item["cve"], item["url"])]
            if item["text"] not in originals:
                shortened = any(text.startswith(item["text"]) for text in originals)
                report["shortened_gold_evidence" if shortened else "unmatched_gold_evidence"].append(r["id"])
    held_out = {g[2] for r in rows if r["split"] != "train" for g in r["gold"] if g[2]}
    report["held_out_gold_in_mined_evidence"] = sorted(
        held_out & {e["cve"] for r in mined for e in r["evidence"]}
    )
    test = {r["id"]: r for r in rows if r["split"] == "test"}
    report["stages"] = {}
    for stage in ["sft-parent", *training]:
        predictions = [p for p in pred if p["split"] == "test" and p["stage"] == stage]
        if len(predictions) != len(test) or {p["id"] for p in predictions} != test.keys():
            raise ValueError(f"Incomplete or duplicate predictions for {stage}")
        en = [p for p in predictions if is_english(test[p["id"]])]
        groups = training.get(stage, [])
        report["stages"][stage] = {
            "test_exact": sum(p["exact"] for p in predictions), "english_test_exact": sum(p["exact"] for p in en),
            "english_test_size": len(en), "groups": len(groups),
            "varied_groups": sum(len(set(g["rewards"])) > 1 for g in groups),
            "clipped": sum(g["clipped_completions"] for g in groups),
            "groups_outside_mined": len({g["id"] for g in groups} - {r["id"] for r in mined}),
        }
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", type=Path)
    parser.add_argument("rl", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = run(args.suite, args.rl)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

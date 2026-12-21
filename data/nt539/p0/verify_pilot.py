"""Audit only this pilot and the prior sampled RL training responses, using the standard library."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import math
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]))
from build import build, ROOT, KINDS, read, matches
from scope import audit
from training.p0_reward import facts, score
from verify import indexed, grade_completion


def grade(row, text):
    ref = json.loads(row["messages"][-1]["content"])
    return score(text, ref["affected_cves"], ref["asserted_cves"], row["metadata"]["evidence_map"], facts(row))


def validate_inputs():
    generated = build()
    used = {}
    for key, rows in generated.items():
        assert read(HERE / "cases" / f"{key}.jsonl") == rows
        assert len(indexed(rows)) == (48 if key == "probe" else 144)
        assert len({i["messages"][1]["content"] for i in rows}) == len(rows)
        used[key] = set()
        for row in rows:
            m = row["metadata"]
            used[key].update(m["evidence_map"].values())
            if m.get("requested"):
                used[key].add(m["requested"])
            assert grade(row, row["messages"][2]["content"])["reward"] == 1, row["id"]
    assert used["probe"].isdisjoint(used["control"] | used["varied"])
    assert not used["probe"].intersection({r["metadata"]["family"] for r in read(ROOT/"training/train.jsonl")})
    rules = {r["cve"]: r for r in read(ROOT / "rules.jsonl")}
    for key in ("probe", "varied"):
        counts = Counter()
        for row in generated[key]:
            m = row["metadata"]
            counts[m["kind"]] += 1
            keep = set()
            for tag, cid in m["evidence_map"].items():
                record = rules[cid]
                assert f"[{tag}] {cid} |" in row["messages"][1]["content"]
                if m["requested"] and m["requested"] != cid:
                    continue
                if m["inventory"] and not m["inventory"]["running"]:
                    continue
                if m["year"] and not record["published"].startswith(str(m["year"])):
                    continue
                if record["product"] == m["product_id"] and matches(record, m["version"]):
                    keep.add(cid)
            assert keep == set(m["gold_affected"]), row["id"]
            k = m["kind"]
            if k in ("zero", "one", "several", "long"):
                assert {"zero": not keep, "one": len(keep)==1, "several": 2<=len(keep)<=3,
                        "long": len(keep)>=4}[k], row["id"]
        assert counts == {k: len(generated[key]) // 8 for k in KINDS}
    return generated


def reward_replay():
    train = indexed(read(ROOT / "training/train.jsonl"))
    results = {}
    for method in ("grpo", "rloo"):
        steps = json.loads((ROOT / f"results/rl/{method}-steps.json").read_bytes())
        totals = Counter()
        for step in steps:
            for group in step["groups"]:
                row = train[group["id"]]
                for raw, old in zip(group["texts"], group["rewards"], strict=True):
                    new = grade(row, raw)
                    totals["samples"] += 1
                    totals["old_max"] += old == 1
                    totals["new_max"] += new["reward"] == 1
                    totals["missed"] += new.get("missed", 0)
                    totals["outside"] += new.get("outside_evidence", 0)
                    if old == 1 and row["metadata"]["scenario"] == "false_year":
                        totals["old_max_year"] += 1
                        totals["new_max_year_among_old_max"] += new["reward"] == 1
        results[method] = dict(totals)
    return results


def evaluate(probe):
    folder = HERE / "results"
    checks = json.loads((folder / "checksums.json").read_bytes())
    for name in ("parent.jsonl", "control.jsonl", "varied.jsonl", "run.json", "scores.json"):
        assert sha256((folder / name).read_bytes()).hexdigest() == checks[name], name
    run = json.loads((folder / "run.json").read_bytes())
    assert run["sft_sha256"] == json.loads((ROOT / "results/kaggle/checksums.json").read_bytes())["sft/adapter_model.safetensors"]
    for name in ("control", "varied", "probe"):
        assert sha256((HERE/"cases"/f"{name}.jsonl").read_bytes()).hexdigest() == run["hashes"][name]
    for arm in run["training"].values():
        assert len(arm["losses"]) == 18 and all(map(math.isfinite, arm["losses"]))
    logged = json.loads((folder/"scores.json").read_bytes())
    results = {}
    cases = indexed(probe)
    for name in ("parent", "control", "varied"):
        answers = indexed(read(folder / f"{name}.jsonl"))
        assert cases.keys() == answers.keys()
        by_kind = {k: 0 for k in KINDS}
        strict = {k: 0 for k in KINDS}
        totals = Counter()
        for key, row in cases.items():
            record = answers[key]
            raw = record["raw"]
            claims, citations, _ = grade_completion(row, raw)
            exact = claims and citations
            assert (claims, citations, exact) == (record["claims_exact"], record["grounded"], record["exact"])
            new = grade(row, raw)
            kind = row["metadata"]["kind"]
            by_kind[kind] += exact
            strict[kind] += new["exact"]
            totals["n"] += 1
            totals["expected_ids"] += len(row["metadata"]["gold_affected"])
            if new["valid"]:
                predicted = set(json.loads(raw)["affected_cves"])
                totals["matched_ids"] += len(predicted & set(row["metadata"]["gold_affected"]))
                totals["predicted_ids"] += len(predicted)
            totals["old_exact"] += exact
            totals["p0_exact"] += new["exact"]
            totals["clipped"] += record["clipped"]
            totals["invalid"] += not new["valid"]
            for part in ("verdict", "sets", "citations", "factual", "missed", "outside_evidence", "wrong_in_evidence"):
                totals[part] += new.get(part, 0)
        assert totals["old_exact"] == logged[name]["exact"]
        results[name] = dict(totals, by_kind=by_kind, p0_by_kind=strict)
    return results


def list_check(probe):
    expected = {r["id"]: r["metadata"] for r in probe if r["metadata"]["kind"] in KINDS[:4]}
    predicted = indexed(read(HERE / "results/enumerated.jsonl"))
    assert predicted.keys() == expected.keys() and len(expected) == 24
    correct = 0
    for key, meta in expected.items():
        pairs = predicted[key]["matches"]
        assert all(meta["evidence_map"].get(label) == cid for label, cid in pairs.items())
        correct += set(pairs.values()) == set(meta["gold_affected"])
    return dict(n=len(expected), correct=correct, expected_ids=sum(len(m["gold_affected"]) for m in expected.values()))


def verify():
    data = validate_inputs()
    return dict(generation=evaluate(data["probe"]), router=audit(), reward_replay=reward_replay(),
                enumeration=list_check(data["probe"]))


def show_case(key):
    probe = indexed(read(HERE / "cases/probe.jsonl"))
    if key not in probe:
        raise SystemExit(f"Unknown probe ID {key}")
    item = probe[key]
    print(item["messages"][1]["content"])
    print("Expected", item["messages"][2]["content"])
    for arm in ("parent", "control", "varied"):
        raw = indexed(read(HERE / "results" / f"{arm}.jsonl"))[key]["raw"]
        print(arm, raw)
        print(json.dumps(grade(item, raw), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", help="Inspect one pilot question with all three graded responses")
    args = parser.parse_args()
    if args.case:
        show_case(args.case)
    else:
        report = verify()
        assert report == json.loads((HERE / "results/summary.json").read_bytes())
        print(json.dumps(report, indent=2))

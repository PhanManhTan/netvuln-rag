"""Audit the shared Qwen3.5 experiment using only saved files and Python's standard library."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import math
from pathlib import Path
from statistics import pstdev
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
APP = HERE.parent
DATA = APP.parent
RESULTS = HERE / "results"
sys.path[:0] = [str(HERE), str(APP)]
from diagnose import inspect_mentions
from id_sets import set_metrics
from import_run import NAMES, render
from load_adapter import BASE, REVISION
from reward_audit import expected, indexed, paired, score
from score import STAGES, evaluate_saved, rows

RAW = ["run.json", "summary.json", "graded.jsonl", "groups.json", "retrieval.jsonl",
       *(s + ".jsonl" for s in STAGES)]


def audit_groups(folder, run):
    source = DATA / "p0/cases/varied.jsonl"
    assert sha256(source.read_bytes()).hexdigest() == "44adee4aff88d2d639dad065b3939027a0c0ed7382a8b63f2b78612e75d655d9"
    train = indexed(source)
    selected, counts = [], Counter()
    for key, row in train.items():
        kind = row["metadata"]["kind"]
        if counts[kind] < 2:
            counts[kind] += 1
            selected.append(key)
    groups = json.loads((folder / "groups.json").read_bytes())
    assert [g["id"] for g in groups] == selected and len(selected) == 16 and len(counts) == 8
    updates = clipped = 0
    for group in groups:
        ref = expected(train[group["id"]])
        values = [score(reply, *ref)["reward"] for reply in group["texts"]]
        assert len(values) == 4 and 0 <= group["clipped"] <= 4
        assert all(abs(a-b) < 1e-6 for a,b in zip(values, group["rewards"], strict=True))
        used = not group["clipped"] and pstdev(values) > 1e-5
        assert used == ("grad_norm" in group)
        if used:
            assert math.isfinite(group["grad_norm"])
            updates += 1
        clipped += bool(group["clipped"])
    assert updates == run["updates"]
    return dict(updates=updates, clipped_groups=clipped, constant_unclipped_groups=16-updates-clipped)


def audit(folder):
    run = json.loads((folder / "run.json").read_bytes())
    assert run["router"] == run["model"] == BASE and run["revision"] == REVISION
    assert run["shared_base"] and run["application_only"] and run["seed"] == 539 and run["top_k"] == 20
    assert run["dtype"] == "float32" and run["thinking"] is False
    assert run["adapters"]["r8"] == "d4feec02c36343890850ed47c3e80f02b8f202f3ed4f17f0dab3b1804e040561"
    with ZipFile(APP / "frozen-input.zip") as z:
        assert z.testzip() is None
        snapshot = list(map(json.loads, z.read("questions.jsonl").splitlines()))
        active = rows(DATA / "qa/questions.jsonl") + rows(DATA / "qa/controls.jsonl")
        assert [(x["id"], x["question"], x["inventory"]) for x in snapshot] == [
            (x["id"], x["question"], x.get("inventory")) for x in active]
    report = evaluate_saved(DATA, folder)
    trace = indexed(folder / "retrieval.jsonl")
    old = indexed(APP / "shared_results/retrieval.jsonl")
    changed = {field: [k for k in trace if trace[k][field] != old[k][field]]
               for field in ("action", "status", "version", "citations", "candidates")}
    for row in trace.values():
        for c in row["citations"]:
            assert f"[{c['source_id']}] {c['vulnerability_id']} |" in row["answer"] and c["url"] in row["answer"]
    prompts = {}
    for stage in STAGES:
        name = stage + ".jsonl"
        previous = indexed(APP / "shared_results" / name)
        current = indexed(folder / name)
        prompts[stage] = [k for k in current if current[k].get("prompt_sha256") != previous[k].get("prompt_sha256")]
    assert not prompts["llm"]
    gold = {r["id"]:r["expected_cves"] for r in rows(DATA / "qa/questions.jsonl")}
    for row in rows(DATA / "qa/controls.jsonl"):
        if row["gold_id"]:
            gold[row["id"]] = gold[row["gold_id"]]
    assert len(gold) == 27 and sum(map(len,gold.values())) == 587
    targets = {k:(ids, ids, {c["source_id"]:c["vulnerability_id"] for c in trace[k]["citations"]},
                  {"scenario":"verified"}) for k,ids in gold.items()}
    reward = paired(targets, indexed(folder / "rag_sft.jsonl"), indexed(folder / "rag_sft_grpo.jsonl"))
    return dict(run=run, optim=audit_groups(folder,run), sets=set_metrics(DATA,folder),
                mentions=inspect_mentions(DATA,folder), routes_changed=changed, prompts_changed=prompts,
                reward=reward, checksums={name:sha256((folder / name).read_bytes()).hexdigest() for name in RAW}), report


def table(a, report):
    lines = ["## Order-independent CVE recovery", "",
             "The 27 answerable questions require 587 ID occurrences across lists. Each list is a set. "
             "Order and duplicates have no effect here. Unreadable affected_cves arrays earn zero hits. "
             "Raw mentions include IDs anywhere in a reply and carry no implication of a correct claim.", "",
             "| Condition | Exact sets | Declared hits | Recall | Extra IDs | Raw hits | Correctly cited claims |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for stage, label in zip(STAGES, NAMES, strict=True):
        s = a["sets"][stage]
        cited = report["application"][stage]["by_category"]["lists"]["cited"]
        lines.append(f"| {label} | {s['exact']}/27 | {s['hits']}/587 | {s['recall']:.2%} | {s['extra']} | "
                     f"{a['mentions'][stage]['hits']}/587 | {cited}/587 |")
    o, r = a["optim"], a["reward"]
    lines.extend(["", render(report), "",
                  "Exact answer accuracy requires the verdict and ID sets to agree with the gold claims and prose. "
                  "Strict accuracy adds correct citations and an unclipped answer. The 12 controls can pass via "
                  "a backend gate. Catalog misses count raw IDs absent from the frozen 450,599-ID catalog. "
                  "The catalog includes rejected records. Zero misses do not guarantee factual answers.", "",
                  f"Across 16 groups of four samples, {o['updates']} produced an update, {o['clipped_groups']} "
                  f"included a truncated sample and {o['constant_unclipped_groups']} remaining groups had constant rewards. "
                  f"On 27 greedy list replies, mean P0 reward went from {r['sft']['mean']:.4f} to "
                  f"{r['grpo']['mean']:.4f}. It improved on {r['improved']}, tied on {r['tied']} and declined on "
                  f"{r['regressed']}. These reused development questions do not measure generalization.", ""])
    return "\n".join(lines)


def verify(source=None):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    if source:
        a, report = audit(source)
        weights = source / "grpo/adapter_model.safetensors"
        assert sha256(weights.read_bytes()).hexdigest() == a["run"]["adapters"]["grpo"]
        RESULTS.mkdir(exist_ok=True)
        for name in RAW:
            (RESULTS / name).write_bytes((source / name).read_bytes())
        (RESULTS / "audit.json").write_bytes((json.dumps(a, indent=2) + "\n").encode())
        (RESULTS / "table.md").write_bytes(table(a,report).encode())
    a, report = audit(RESULTS)
    assert json.loads((RESULTS / "audit.json").read_bytes()) == a
    assert (RESULTS / "table.md").read_text(encoding="utf-8") == table(a,report)
    return a


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--import-run", type=Path, help="Import a downloaded evaluation directory")
    result = verify(parser.parse_args().import_run)
    print("Verified 156 replies and 64 training rewards.", result["optim"])
    print((RESULTS / "table.md").read_text(encoding="utf-8"))

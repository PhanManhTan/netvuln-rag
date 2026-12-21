"""Recompute the rank, routing, retrieval and list-generation pilot from saved outputs."""
import argparse
from collections import Counter
import csv
import hashlib
import json
import math
import re
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
from training.p0_reward import ID, facts, score

OUT = HERE/"results"
DATA = HERE.parent/"p0/cases"


def rows(path):
    return list(map(json.loads, path.read_bytes().splitlines()))


def grade(row, answer):
    gold = json.loads(row["messages"][2]["content"])
    return score(answer, gold["affected_cves"], gold["asserted_cves"], row["metadata"]["evidence_map"], facts(row))


def catalog_ids():
    folder = HERE.parent/"catalog"
    meta = json.loads((folder/"manifest.json").read_bytes())
    raw = (folder/meta["file"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == meta["sha256"]
    return set(raw.decode("ascii").splitlines())


def evaluate(folder):
    catalog = catalog_ids()
    run = json.loads((folder/"run.json").read_bytes())
    for name, digest in run["hashes"].items():
        assert hashlib.sha256((DATA/(name+".jsonl")).read_bytes()).hexdigest() == digest
    dev = rows(DATA/"probe.jsonl")
    train = {r["id"]:r for r in rows(DATA/"varied.jsonl")}
    assert len(dev) == 48 and len(train) == 144
    prior = rows(HERE.parent/"training/train.jsonl")
    def evidence(records):
        return {cid for item in records for cid in item["metadata"]["evidence_map"].values()}
    assert len(evidence(dev)) == 21
    assert len({cid for item in dev for cid in item["metadata"]["gold_affected"]}) == 15
    assert sum(len(item["metadata"]["gold_affected"]) for item in dev) == 69
    for source in (prior, train.values()):
        assert evidence(dev).isdisjoint(evidence(source))
        assert {r["metadata"]["question"] for r in dev}.isdisjoint(r["metadata"]["question"] for r in source)
    result = {}
    assert set(run["scores"]) == ({"r4","r8","r16","grpo"} if run["parent"] else {"base","r8"})
    for name, stats in run["scores"].items():
        counts, by_type = Counter(), Counter()
        raw = rows(folder/(name+".jsonl"))
        for item, r in zip(raw, dev, strict=True):
            assert item["id"] == r["id"]
            g = grade(r, item["raw"])
            # Scan even invalid JSON for catalog misses. A catalog hit does not prove applicability.
            ids = set(ID.findall(item["raw"].upper()))
            counts["raw_id_mentions"] += len(ids)
            counts["raw_outside_catalog"] += len(ids-catalog)
            counts["raw_outside_evidence"] += len(ids-set(r["metadata"]["evidence_map"].values()))
            fence = re.fullmatch(r"\x60{3}(?:json)?\s*(.*?)\s*\x60{3}", item["raw"].strip(), re.I|re.S)
            normalized = grade(r, fence[1]) if fence else g
            counts["unfenced_valid"] += int(normalized["valid"])
            counts["unfenced_exact"] += int(normalized["exact"])
            assert all(item[k] == v for k,v in g.items())
            by_type[r["metadata"]["kind"]] += int(g["exact"])
            if g["valid"]:
                counts["predicted_"+json.loads(item["raw"])["verdict"]] += 1
            counts["invalid"] += int(not g["valid"])
            counts["clipped"] += int(item["clipped"])
            for k in ("exact","verdict","sets","citations","missed","outside_evidence","wrong_in_evidence","bad_references"):
                counts[k] += int(g.get(k,0))
            # Invalid outputs recover zero usable IDs, even if there is text resembling an ID.
            counts["unrecovered"] += g["missed"] if g["valid"] else len(r["metadata"]["gold_affected"])
        assert all(counts[k] == v for k,v in stats.items())
        result[name] = dict(counts, by_type=dict(by_type))
    for t in run["training"].values():
        assert len(t["losses"]) == 18 and all(math.isfinite(v) for v in t["losses"])
    if run["parent"]:
        chosen = max(run["training"],key=lambda k:(result[k]["exact"],-result[k]["missed"]-69*result[k]["invalid"],-int(k[1:])))
        assert chosen == run["chosen"]
        groups = json.loads((folder/"groups.json").read_bytes())
        assert len(set(g["id"] for g in groups)) == len(groups) == 16
        assert set(Counter(train[g["id"]]["metadata"]["kind"] for g in groups).values()) == {2}
        for g in groups:
            assert len(g["texts"]) == 4
            for raw, reward in zip(g["texts"], g["rewards"], strict=True):
                assert abs(grade(train[g["id"]],raw)["reward"]-reward) < 1e-6
            assert ("grad_norm" in g) == (not g["clipped"] and len(set(g["rewards"])) > 1)
        assert sum("grad_norm" in g for g in groups) == run["updates"]
        a, b = [set(r["id"] for r in rows(folder/(name+".jsonl")) if r["exact"]) for name in (chosen,"grpo")]
        result["transition"] = dict(selected=chosen,updates=run["updates"],gained=sorted(b-a),lost=sorted(a-b))
    return result


def pipeline():
    gold = {r["id"]:set(r["expected_cves"]) for r in rows(HERE.parent/"qa/questions.jsonl")}
    summary = {}
    for trial in ("before_parser_fix","pipeline"):
        data = rows(OUT/(trial+".jsonl"))
        assert [r["id"] for r in data] == list(range(1,20))
        errors = []
        for r in data:
            expected = gold.get(r["gold"]+"-01")
            wanted = "answered" if expected is not None else r["gold"]
            refs = {c["vulnerability_id"]:c["url"] for c in r["citations"]}
            assert len(refs) == len(r["citations"]) == len(r["affected"])
            assert set(refs) == set(r["affected"])
            assert all(url == "https://nvd.nist.gov/vuln/detail/"+c for c,url in refs.items())
            if r["status"] != wanted or set(refs) != (expected or set()):
                errors.append(r["id"])
        summary[trial] = dict(raw_action_correct=sum(r["target"]==r["model"] for r in data),
                              errors=errors,correct=len(data)-len(errors),citations=sum(len(r["citations"]) for r in data))
    with (ROOT/"data/reference/nvd/version-gold/2026-12-11/answers.csv").open(encoding="utf-8-sig") as f:
        reviewed = {r["case_id"]:sorted(k for k,v in json.loads(r["extra_cve_reasons"]).items()
                                       if v=="verified_missing_cpe") for r in csv.DictReader(f)}
    sweep = rows(OUT/"top_k.jsonl")
    for k in (3,5,10,20,50):
        selected = [r for r in sweep if r["k"] == k]
        assert [r["id"] for r in selected] == list(range(1,10))
        counts = Counter()
        for r in selected:
            row = data[r["id"]-1]
            assert sorted(row["affected"]) == sorted(r["confirmed"])
            assert reviewed[row["gold"]] == r["reviewed"]
            assert max(len(r["ranked"]),len(r["candidates"])) <= k
            assert not set(r["confirmed"]).intersection(r["candidates"])
            counts["rrf_hits"] += len(set(r["confirmed"]).intersection(r["ranked"]))
            counts["confirmed"] += len(r["confirmed"])
            counts["candidates"] += len(r["candidates"])
            counts["reviewed_hits"] += len(set(r["reviewed"]).intersection(r["candidates"]))
            counts["reviewed_total"] += len(r["reviewed"])
        summary[str(k)] = dict(counts)
    return summary


def replay(write=False):
    verified = {r["id"]:r["affected"] for r in rows(OUT/"pipeline.jsonl") if r["status"]=="answered"}
    records = {r["id"]:r for r in rows(OUT/"pipeline.jsonl") if r["status"]=="answered"}
    requests = rows(OUT/"requests.jsonl")
    validated = []
    result = {}
    for name in ("r8","grpo"):
        for mode in ("whole","four","long"):
            directory = "long_replay" if mode=="long" else "replay"
            predictions = rows(OUT/directory/(name+".jsonl"))
            inputs = [r for r in requests if r["mode"]=="whole"] if mode=="long" else requests
            counts = Counter()
            failures, seen = set(),set()
            merged = {n: [] for n in verified}
            fallback = {n: [] for n in verified}
            for q,r in zip(inputs,predictions,strict=True):
                assert all(q[k] == r[k] for k in ("mode","id","start"))
                if r["mode"] != ("whole" if mode=="long" else mode):
                    continue
                n, offset = r["id"], r["start"]
                ids = verified[n][offset:offset+4] if mode=="four" else verified[n]
                evidence = {f"S{i}":cid for i,cid in enumerate(ids,1)}
                assert all(f"[{k}] {cid} |" in q["text"] for k,cid in evidence.items())
                for cid in ids:
                    assert (n,cid) not in seen
                    seen.add((n,cid))
                g = score(r["raw"],ids,ids,evidence,{"scenario":"verified"})
                accepted = g["exact"] and not r["clipped"]
                if accepted:
                    # Use only checked identifiers from the generator. Rebind local S labels
                    # to their original URLs during rendering and discard free-form prose.
                    merged[n].extend(cid.upper() for cid in json.loads(r["raw"])["affected_cves"])
                else:
                    failures.add(n)
                    fallback[n].append(offset)
                    merged[n].extend(ids)
                counts["batches"] += 1
                counts["accepted"] += int(accepted)
                counts["clipped"] += int(r["clipped"])
                counts["invalid"] += int(not g["valid"])
                counts["unrecovered"] += g.get("missed",len(ids))
            assert seen == {(i,c) for i,ids in verified.items() for c in ids}
            for n, ids in merged.items():
                assert sorted(ids) == sorted(verified[n])
                if mode == "four":
                    row = records[n]
                    urls = {c["vulnerability_id"]: c["url"] for c in row["citations"]}
                    lines = [f"Indexed rules match {len(ids)} CVEs for release {row['version']}. "
                             "Device configuration and package patches still require verification."]
                    lines.extend(f"[S{i}] {cid} | {urls[cid]}" for i, cid in enumerate(ids, 1))
                    validated.append(dict(adapter=name,id=n,question=row["question"],
                                          fallback_offsets=fallback[n],answer="\n".join(lines)))
            result[name+"_"+mode] = dict(counts,complete_lists=len(verified)-len(failures))
    if write:
        (OUT/"validated.jsonl").write_bytes("".join(json.dumps(r)+"\n" for r in validated).encode())
    assert rows(OUT/"validated.jsonl") == validated
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    args = parser.parse_args()
    budget = json.loads((OUT/"budget.json").read_bytes())
    assert [r["id"] for r in budget["cases"]] == list(range(1, 10))
    assert sum(r["whole"] > budget["max_new_tokens"] for r in budget["cases"]) == 8
    assert max(max(r["four"]) for r in budget["cases"]) == 199
    result = dict(qwen25=evaluate(OUT/"qwen25"),qwen35=evaluate(OUT/"qwen35"),retrieval=pipeline(),replay=replay(args.write))
    path = OUT/"summary.json"
    if args.write:
        path.write_bytes((json.dumps(result,indent=2)+"\n").encode())
    assert json.loads(path.read_bytes()) == result
    manifest_path = OUT/"checksums.json"
    files = sorted(f for f in HERE.rglob("*") if f.is_file() and f != manifest_path
                   and f.suffix in {".json",".jsonl",".ipynb",".py"})
    digests = {f.relative_to(HERE).as_posix():hashlib.sha256(f.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
               for f in files}
    if args.write:
        manifest_path.write_bytes((json.dumps(digests,indent=2)+"\n").encode())
    assert json.loads(manifest_path.read_bytes()) == digests
    print("Verified both model runs, 64 rollouts, 19 pipeline cases, 45 retrieval runs and 132 list generations.")


if __name__ == "__main__":
    main()

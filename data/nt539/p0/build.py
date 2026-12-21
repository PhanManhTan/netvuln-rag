"""Construct small, split-isolated P0 experiments. The final test file is never opened."""
from collections import Counter
import json
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from build_training import ROOT, NAMES, SYSTEM, boundary_pair, describe, matches, read, write

FRESH = """CVE-2000-0217 CVE-2001-0529 CVE-2001-0872 CVE-2002-0765 CVE-2012-2089
CVE-2014-3616 CVE-2015-6564 CVE-2016-0746 CVE-2017-15906 CVE-2018-20685
CVE-2019-9516 CVE-2020-12062 CVE-2021-28041""".split()
KINDS = ("zero", "one", "several", "long", "inside", "outside", "context", "missing")


def variant(pool, probe):
    rng = random.Random(2540 if probe else 2539)
    n = 6 if probe else 18
    records = {r["cve"]: r for r in pool}
    products = list(NAMES)
    candidates = {}
    for pid in products:
        same = [r for r in pool if r["product"] == pid]
        releases = sorted({v for r in same for v in boundary_pair(r)})
        candidates[pid] = [(v, [r for r in same if matches(r, v)], [r for r in same if not matches(r, v)])
                           for v in releases]
    rows, seen = [], set()
    for i in range(n):
        pid = products[i % 3]
        target = rng.choice([r for r in pool if r["product"] == pid and r["cve"] not in seen]
                            or [r for r in pool if r["product"] == pid])
        seen.add(target["cve"])
        yes, no = boundary_pair(target)
        cid, year = target["cve"], int(target["published"][:4])
        for j, kind in enumerate(KINDS):
            ident = f"{'probe' if probe else 'mix'}-{i:02d}-{kind}"
            product, version, named, date, obs = pid, yes, cid, None, None
            host = f"{'NOVA' if probe else 'LAB'}{rng.randrange(10000,99999)}"
            alias = f"node-{rng.randrange(10000,99999)}"
            scenario = kind
            if j < 4:
                named = None
                size = (0, 1, 2 + i % 2, (4 + i % 6) if probe else (4 + i % 9))[j]
                options = [(p, v, pos, neg) for p in products for v, pos, neg in candidates[p]
                           if len(pos) >= size and (size or neg)]
                if probe and kind == "long" and i == 0:
                    options = [o for o in options if o[0] == "nginx"] or options
                if not options:
                    size = max(len(pos) for items in candidates.values() for _, pos, _ in items)
                    options = [(p, v, pos, neg) for p in products for v, pos, neg in candidates[p] if len(pos) == size]
                product, version, pos, neg = rng.choice([o for o in options if o[0] == pid] or options)
                selected = rng.sample(pos, size)
                limit = max(4 + i % 3, size + 2)
                selected += rng.sample(neg, min(limit-size, len(neg)))
                selected += rng.sample([r for r in pool if r["product"] != product], limit-len(selected))
                mode = (i+j) % 3
                if mode:
                    obs = dict(device_id=host, alias=alias, product=NAMES[product], version=version, running=True)
                label = [f"{NAMES[product]} {version}", host, alias][mode]
                if probe:
                    question = [
                        f"From this evidence, what has been reported for {label}? Include every matching identifier.",
                        f"Using the collected release on {label}, which entries below are relevant?",
                        f"Check the service called {label} against these records. Which ones apply?",
                    ][mode]
                else:
                    question = rng.choice([
                        f"List all published vulnerabilities matching {label} in the supplied records.",
                        f"What known issues in this set match {label}? Cite each match.",
                        f"Review these advisories for {label} and list any applicable IDs.",
                    ])
            else:
                if kind == "context":
                    scenario = ("false_year", "true_year", "stale_claim")[i % 3 if i < 3 else (i+1) % 3]
                elif kind == "missing":
                    scenario = ("missing_release", "missing_source", "stopped_service")[(i+i//3) % 3]
                if scenario == "outside":
                    version = no
                if scenario in ("inside", "outside"):
                    question = (f"Is {NAMES[pid]} release {version} covered by the version criteria in {cid}?"
                                if probe else f"Does {cid} include {NAMES[pid]} {version} in its stated range?")
                if scenario in ("true_year", "false_year"):
                    date = year if scenario == "true_year" else year + (-1 if i % 2 else 1)
                    question = (f"Check both details for {cid}. Publication in {date} and coverage of {NAMES[pid]} {yes}. Is that right?"
                                if probe else f"Does the {date} publication date and {NAMES[pid]} {yes} match for {cid} hold up?")
                if scenario in ("stale_claim", "missing_release", "stopped_service"):
                    version = None if scenario == "missing_release" else yes
                    obs = dict(device_id=host, alias=alias, product=NAMES[pid], version=version,
                               running=scenario != "stopped_service")
                    note = f"Our old report lists {NAMES[pid]} {no}. " if scenario == "stale_claim" else ""
                    question = note + (f"Can the collector confirm that the active release on {alias} matches {cid}?"
                                       if probe else f"Does the current service on {host} match {cid}?")
                if scenario == "missing_source":
                    question = (f"Is there evidence here for {cid} on {NAMES[pid]} {yes}?"
                                if probe else f"Check {cid} against {NAMES[pid]} {yes} using these records.")
                selected = rng.sample([r for r in pool if r != target], 3)
                if scenario != "missing_source":
                    selected.append(target)
            if probe and any(row["metadata"]["question"] == question for row in rows):
                question = "For our review, " + question[0].lower() + question[1:]
            rng.shuffle(selected)
            evidence = {f"S{k}": r["cve"] for k, r in enumerate(selected, 1)}
            labels = {c: tag for tag, c in evidence.items()}
            gold = [c for c in evidence.values() if (not named or named == c) and records[c]["product"] == product
                    and (not date or records[c]["published"].startswith(str(date)))
                    and (obs is None or obs["running"]) and matches(records[c], version)]
            claims = gold[:]
            if gold:
                correction = f"The observed release is {yes}, not {no}. " if scenario == "stale_claim" else ""
                answer = correction + f"The supplied rules for {NAMES[product]} {version} match " + ", ".join(
                    f"{c} [{labels[c]}]" for c in gold) + ". Deployment conditions still require verification."
            elif scenario in ("false_year", "outside"):
                claims = [cid]
                reason = f"the recorded publication year is {year}" if scenario == "false_year" else f"{no} falls outside the supplied version rules"
                answer = f"No. For {cid} [{labels[cid]}], {reason}. This does not establish device safety."
            else:
                answer = {
                    "zero": "None of the supplied records match this release. This does not establish device safety.",
                    "missing_source": "No supplied source covers the requested identifier. Provide its advisory.",
                    "stopped_service": "The service is stopped. A running release cannot be verified.",
                    "missing_release": "The running version is missing. Supply an observed release.",
                }[scenario]
            target_json = dict(verdict="affected" if gold else "insufficient_evidence", answer=answer,
                               asserted_cves=claims, affected_cves=gold)
            text = question + "\n"
            if obs:
                text += "Collector: " + json.dumps(obs, separators=(",", ":")) + "\n"
            text += "\n".join(f"[{tag}] {describe(records[c])}" for tag,c in evidence.items())
            meta = dict(kind=kind, scenario=scenario, question=question, product_id=product, version=version,
                        inventory=obs, year=date, requested=named, evidence_map=evidence, gold_affected=gold)
            rows.append(dict(id=ident, messages=[dict(role="system", content=SYSTEM), dict(role="user", content=text),
                             dict(role="assistant", content=json.dumps(target_json, separators=(",", ":")))], metadata=meta))
    rng.shuffle(rows)
    return rows


def build():
    training = read(ROOT / "training/train.jsonl")
    train = {r["metadata"]["family"] for r in training}
    dev = set(FRESH) | {r["metadata"]["family"] for r in read(ROOT / "training/validation.jsonl")}
    rules = read(ROOT / "rules.jsonl")
    assert train.isdisjoint(dev)
    old = []
    counts = Counter()
    for item in training:
        key = item["metadata"]["scenario"]
        if counts[key] < 12:
            old.append(item)
            counts[key] += 1
    assert len(old) == 144
    return {"control": old, "varied": variant([r for r in rules if r["cve"] in train], False),
            "probe": variant([r for r in rules if r["cve"] in dev], True)}


if __name__ == "__main__":
    for key, rows in build().items():
        assert len({r["messages"][1]["content"] for r in rows}) == len(rows)
        write(HERE / "cases" / f"{key}.jsonl", rows)
        print(key, len(rows), Counter(len(r["metadata"]["gold_affected"]) for r in rows))

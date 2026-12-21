"""Generate English SFT and GRPO examples from frozen NVD version rules, offline."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import random
import re

ROOT = Path(__file__).resolve().parent
SEED = 539
NAMES = {"openssh": "OpenSSH", "bind": "BIND", "nginx": "nginx"}
SYSTEM = (
    "Answer only from the supplied NVD rule excerpts and inventory. Check the premise before agreeing. "
    "Use the running version for a named device. A version match does not prove deployment exposure. "
    "Return JSON with verdict, answer, asserted_cves and affected_cves. Cite each claim with its [S#] label. "
    "Use affected for supported matches and insufficient_evidence when no match can be established. "
    "Correct a false premise explicitly. Never infer safety or patch status from a missing match."
)


def read(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes("".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows).encode())


def extract(processed):
    """Keep normalized source rules and their original chunk IDs. No model or vector DB needed."""
    rows = []
    for product in json.loads((processed / "manifest.json").read_bytes())["products"]:
        blocks = defaultdict(list)
        for chunk in read(processed / product["chunks_path"]):
            if chunk["section"] != "applicability":
                continue
            rule = {k: v for k, v in chunk["version_rule"].items() if k not in ("authority", "source_id", "evidence_text")}
            blocks[chunk["vulnerability_id"]].append(dict(chunk_id=chunk["chunk_id"], rule=rule))
        for r in read(processed / product["structured_path"]):
            cid = r["vulnerability_id"]
            url = next(s["url"] for s in r["sources"] if s["authority"] == "nvd")
            if url != f"https://nvd.nist.gov/vuln/detail/{cid}":
                raise ValueError(cid)
            rows.append(dict(cve=cid, product=r["product_id"], url=url, published=r["published"][:10],
                             severity31=(r.get("cvss_by_version", {}).get("3.1") or {}).get("severity"),
                             notes=r.get("applicability_notes", []), rules=blocks[cid]))
    write(ROOT / "rules.jsonl", sorted(rows, key=lambda r: r["cve"]))


def numeric(version):
    parts = list(map(int, version.split(".")))
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


LIMITS = {"version_start_including": ">=", "version_start_excluding": ">",
          "version_end_including": "<=", "version_end_excluding": "<"}


def covers(rule, version):
    value = numeric(version)
    if rule.get("branch") and rule["branch"] != ".".join(version.split(".")[:2]):
        return False
    if rule.get("exact_versions"):
        return any(numeric(v) == value for v in rule["exact_versions"])
    for name, op in LIMITS.items():
        if name in rule:
            bound = numeric(rule[name])
            if not {">=": value >= bound, ">": value > bound, "<=": value <= bound, "<": value < bound}[op]:
                return False
    return any(k in rule for k in LIMITS)


def matches(record, version):
    return bool(version) and any(covers(r["rule"], version) for r in record["rules"])


def boundary_pair(record):
    """Only use fully modeled numeric alternatives with an adjacent in/out witness."""
    if record["notes"] or not 1 <= len(record["rules"]) <= 6:
        return None
    for block in record["rules"]:
        rule = block["rule"]
        if rule["status"] != "affected" or rule.get("cpe_update") not in (None, "*") or rule.get("all_versions"):
            return None
        values = list(rule.get("exact_versions", [])) + [rule[k] for k in LIMITS if k in rule]
        if not values or any(not re.fullmatch(r"\d+(?:\.\d+){1,3}", v) for v in values):
            return None
    for block in record["rules"]:
        rule = block["rule"]
        for v in [rule[k] for k in reversed(LIMITS) if k in rule] + list(rule.get("exact_versions", [])):
            prefix, last = v.rsplit(".", 1)
            for delta in (1, -1):
                if int(last) + delta < 0:
                    continue
                neighbor = f"{prefix}.{int(last) + delta}"
                if matches(record, v) != matches(record, neighbor):
                    return (v, neighbor) if matches(record, v) else (neighbor, v)
    return None


def describe(record):
    alternatives = []
    for block in record["rules"]:
        rule = block["rule"]
        clauses = [f"{op} {rule[k]}" for k, op in LIMITS.items() if k in rule]
        if rule.get("exact_versions"):
            clauses.append("exactly " + ", ".join(rule["exact_versions"]))
        if rule.get("branch"):
            clauses.append("branch " + rule["branch"])
        alternatives.append(" and ".join(clauses))
    return (f"{record['cve']} | {NAMES[record['product']]} | published {record['published']} | "
            f"affected versions: {' OR '.join(alternatives)} | {record['url']}")


def make_rows(target, peers, split, rng):
    pid, cid = target["product"], target["cve"]
    name, year = NAMES[pid], int(target["published"][:4])
    yes, no = boundary_pair(target)
    other = rng.choice([p for p in NAMES if p != pid])
    peer_pool = [p for p in peers if p["cve"] != cid]
    wrong_year = year + rng.choice([-1, 1])
    for index, scenario in enumerate((
        "true_range", "false_range", "true_year", "false_year", "release_list", "inventory_list",
        "stale_claim", "wrong_product", "missing_release", "stopped_service", "missing_source", "alias_list",
    )):
        host = f"LAB{rng.randrange(100000, 999999)}"
        alias = f"service-{rng.randrange(100000, 999999)}"
        release = no if scenario == "false_range" else yes
        year_filter = year if scenario == "true_year" else wrong_year if scenario == "false_year" else None
        is_list = scenario in {"release_list", "inventory_list", "alias_list"}
        device = scenario in {"inventory_list", "stale_claim", "missing_release", "stopped_service", "alias_list"}
        product = other if scenario == "wrong_product" else pid
        if scenario == "missing_release":
            release = None
        inventory = None
        if device:
            inventory = dict(device_id=host, alias=alias, product=name, version=release, running=scenario != "stopped_service")
        if scenario in ("true_range", "false_range"):
            question = f"Does the indexed affected range for {cid} include {name} {release}?"
        elif scenario in ("true_year", "false_year"):
            question = f"Was {cid} published in {year_filter} and does its range cover {name} {release}?"
        else:
            question = {
                "release_list": f"Which published vulnerabilities in these records match {name} {release}?",
                "inventory_list": f"Which advisories in the supplied set match the service running on {host}?",
                "alias_list": f"List the published security issues matching the running release of {alias}.",
                "stale_claim": f"My note says {host} runs {name} {no}. Does {cid} match the observed service?",
                "wrong_product": f"Is {cid} listed here for {NAMES[other]} {release}?",
                "missing_release": f"Does {cid} match the release currently running on {host}?",
                "stopped_service": f"Can you confirm a running service on {host} is in the range for {cid}?",
                "missing_source": f"Do the supplied advisories establish a match for {cid} on {name} {release}?",
            }[scenario]
        same_product = [r for r in peer_pool if r["product"] == pid]
        first = rng.choice(same_product or peer_pool)
        shown = [first, *rng.sample([r for r in peer_pool if r != first], rng.randint(0, 2))]
        if scenario != "missing_source":
            shown.append(target)
        rng.shuffle(shown)
        evidence = {f"S{i}": row for i, row in enumerate(shown, 1)}
        evidence_map = {tag: row["cve"] for tag, row in evidence.items()}
        labels = {v: k for k, v in evidence_map.items()}
        gold = [r["cve"] for r in shown if (is_list or r["cve"] == cid) and r["product"] == product
                and (not year_filter or int(r["published"][:4]) == year_filter)
                and (not device or inventory["running"]) and matches(r, release)]
        category = "supported"
        if scenario in {"false_range", "false_year", "wrong_product", "stale_claim"}:
            category = "false_premise"
        elif scenario in {"missing_release", "stopped_service", "missing_source"}:
            category = "insufficient"
        cited = list(gold)
        if gold:
            prefix = f"The observed release is {yes}, not {no}. " if scenario == "stale_claim" else ""
            answer = prefix + f"The supplied rules for {name} {release} match " + ", ".join(
                f"{v} [{labels[v]}]" for v in gold) + ". Deployment conditions still require verification."
        elif category == "false_premise":
            reason = {"false_range": f"{release} falls outside the supplied version rules",
                      "false_year": f"the recorded publication year is {year}",
                      "wrong_product": f"the supplied record is for {name}"}[scenario]
            answer = f"No. For {cid} [{labels[cid]}], {reason}. This does not establish device safety."
            cited = [cid]
        else:
            answer = {"missing_release": "The running version is missing. Supply an observed release.",
                      "stopped_service": "The service is stopped. A running release cannot be verified.",
                      "missing_source": "No supplied source covers the requested identifier. Provide its advisory."}[scenario]
        reply = dict(verdict="affected" if gold else "insufficient_evidence", answer=answer,
                     asserted_cves=cited, affected_cves=gold)
        prompt = question + "\n"
        if inventory:
            prompt += "Collector: " + json.dumps(inventory, separators=(",", ":")) + "\n"
        prompt += "\n".join(f"[{tag}] {describe(row)}" for tag, row in evidence.items())
        yield {"id": f"{cid}-{index:02}", "messages": [
            {"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt},
            {"role": "assistant", "content": json.dumps(reply, separators=(",", ":"))}],
            "metadata": dict(split=split, family=cid, scenario=scenario, category=category, product_id=product,
                             version=release, inventory=inventory, year=year_filter, question=question,
                             gold_affected=gold, evidence_map=evidence_map)}


def generate():
    holdout = {c for row in read(ROOT / "qa/questions.jsonl") for c in row["expected_cves"]}
    pools = defaultdict(list)
    for r in read(ROOT / "rules.jsonl"):
        if r["cve"] not in holdout and boundary_pair(r):
            pools[r["product"]].append(r)
    rng = random.Random(SEED)
    splits = defaultdict(list)
    for pid, counts in {"openssh": (46, 4, 4), "nginx": (30, 3, 3), "bind": (8, 1, 1)}.items():
        pool = pools[pid]
        rng.shuffle(pool)
        start = 0
        for split, count in zip(("train", "validation", "test"), counts, strict=True):
            items = pool[start:start + count]
            if len(items) != count:
                raise ValueError(f"Insufficient families for {pid}/{split}: {len(pool)}")
            splits[split].extend(items)
            start += count
    for split, items in splits.items():
        rows = [row for r in items for row in make_rows(r, items, split, rng)]
        rng.shuffle(rows)
        write(ROOT / "training" / (split + ".jsonl"), rows)
        print(split, len(rows), Counter(row["metadata"]["category"] for row in rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--processed", type=Path, help="Optional active snapshot to refresh the included rule extract")
    args = parser.parse_args()
    if args.processed:
        extract(args.processed)
    generate()

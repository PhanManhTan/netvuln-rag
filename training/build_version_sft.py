"""Build version-list SFT/RL rows from processed NVD records (no human labels).

For a product version the gold set is computed with the repo's own VersionMatcher
over NVD CPE rules, the same flow as the Version Gold benchmark. The builder
holds out benchmark version branches. A CVE may still be used for another branch.

    python training/build_version_sft.py \
        --structured data/processed/snapshots/<id>/structured/openssh/vulnerabilities.jsonl \
        --chunks data/processed/snapshots/<id>/chunks/openssh/chunks.jsonl \
        --holdout-gold data/reference/nvd/version-gold/*/answers.csv \
        --output data/sft/version-list-v1
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import re
from collections import defaultdict
from pathlib import Path

import rag.generation as _generation
from data_pipeline.schemas import VulnerabilityRecord
from data_pipeline.versioning import MatchStatus, VersionMatcher
from rag.generation.answers import STRUCTURED_ANSWER_INSTRUCTION, VERSION_LIST_ANSWER_INSTRUCTION, parse_answer

try:  # same helper the retriever uses for severity filters
    from rag.retrieval.retriever import selected_cvss
except ImportError:  # qdrant-client is not installed in lightweight environments
    def selected_cvss(record, version=None):
        return next((record.cvss_by_version[v] for v in ("4.0", "3.1", "3.0") if v in record.cvss_by_version), record.cvss)

PROMPTS = json.loads((Path(_generation.__file__).parent / "prompts.json").read_text(encoding="utf-8"))
SYSTEM = "\n\n".join((PROMPTS["rag_system_prompt"], STRUCTURED_ANSWER_INSTRUCTION, VERSION_LIST_ANSWER_INSTRUCTION))
USER_TEMPLATE = PROMPTS["rag_user_template"]
MATCHER = VersionMatcher()
BRANCH = re.compile(r"^\d+\.\d+")
QUESTIONS = {
    "version": [
        "Which CVEs affect {name} {version}?",
        "List the published vulnerabilities that apply to {name} {version}.",
        "We run {name} {version}. What known CVEs does that release have?",
        "What security issues are recorded for {name} {version}?",
    ],
    "year": [
        "Which CVEs published in {year} affect {name} {version}?",
        "List the {year} vulnerabilities for {name} {version}.",
    ],
    "severity": [
        "Which {severity} severity CVEs affect {name} {version}?",
        "Show the {severity}-rated vulnerabilities for {name} {version}.",
    ],
}


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def branch(version: str) -> str:
    match = BRANCH.match(version)
    return match.group(0) if match else version


def holdout_branches(gold_files: list[Path]) -> set[tuple[str, str]]:
    held = set()
    for path in gold_files:
        with path.open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                held.add((row["product"].casefold(), branch(row["version"])))
    return held


def candidate_versions(records: list[VulnerabilityRecord]) -> list[str]:
    found = set()
    for record in records:
        for rule in record.applicability:
            suffix = rule.cpe_update if rule.cpe_update not in (None, "*", "-") else ""
            found.update(f"{v}{suffix}" for v in rule.exact_versions)
            found.update(v for v in (rule.version_start_including, rule.version_end_including,
                                     rule.version_end_excluding) if v)
    return sorted(v for v in found if BRANCH.match(v))


def load_records(structured: list[Path], chunks: list[Path]) -> tuple[dict[str, list[VulnerabilityRecord]], dict[str, str]]:
    by_product = defaultdict(list)
    for path in structured:
        for row in read_jsonl(path):
            record = VulnerabilityRecord.model_validate(row)
            by_product[record.product_id].append(record)
    overview = {}
    for path in chunks:
        for chunk in read_jsonl(path):
            if chunk["section"] == "overview":
                overview.setdefault(chunk["vulnerability_id"], " ".join(chunk["text"].split()))
    return by_product, overview


def in_scope(record: VulnerabilityRecord, year: str | None, severity: str | None) -> bool:
    if year and (record.published or "")[:4] != year:
        return False
    return not severity or str((selected_cvss(record, None) or {}).get("severity", "")).casefold() == severity.casefold()


def block(label: int, record: VulnerabilityRecord, status: str, summary: str) -> str:
    url = next((s.url for s in record.sources if s.authority == "nvd"), record.sources[0].url)
    published = (record.published or "unreported")[:10]
    severity = (selected_cvss(record, None) or {}).get("severity", "unreported")
    return (f"[S{label}] {record.vulnerability_id}\nSource: {url}\nVersion decision: {status}.\n"
            f"Published {published}; severity {severity}. {summary[:220]}")


def make_row(rng: random.Random, name: str, records: list[VulnerabilityRecord], overview: dict[str, str],
             version: str, max_chars: int) -> dict | None:
    kind = rng.choices(("version", "year", "severity"), (0.6, 0.2, 0.2))[0]
    year = rng.choice(sorted({(r.published or "")[:4] for r in records} - {""})) if kind == "year" else None
    severity = rng.choice(("HIGH", "CRITICAL", "MEDIUM")) if kind == "severity" else None
    decisions = {r.vulnerability_id: MATCHER.evaluate_record(r, version).status for r in records}
    gold_pool = [r for r in records if decisions[r.vulnerability_id] == MatchStatus.AFFECTED and in_scope(r, year, severity)]
    distractors = [r for r in records if r not in gold_pool]
    if kind == "version" and not gold_pool and rng.random() < 0.7:
        return None  # keep empty-gold rows for filtered questions, where they are natural
    n_gold = rng.randint(0, len(gold_pool)) if rng.random() < 0.5 else len(gold_pool)
    chosen = rng.sample(gold_pool, min(n_gold, len(gold_pool)))
    chosen += rng.sample(distractors, min(len(distractors), rng.randint(max(3, len(chosen) // 3), max(12, len(chosen) // 2))))
    rng.shuffle(chosen)

    blocks, evidence, gold, size = [], {}, [], 0
    for record in chosen:
        text = block(len(blocks) + 1, record, decisions[record.vulnerability_id].value, overview.get(record.vulnerability_id, record.description))
        if size + len(text) + 7 > max_chars:
            continue
        size += len(text) + 7
        blocks.append(text)
        label = f"S{len(blocks)}"
        evidence[label] = record.vulnerability_id
        if record in gold_pool:
            gold.append((label, record.vulnerability_id))

    scope = f" published in {year}" if year else f" rated {severity}" if severity else ""
    cves = [cve for _, cve in gold]
    if cves:
        answer = (f"{len(cves)} CVE{'s' if len(cves) != 1 else ''} in the supplied evidence apply to {name} {version}{scope}: "
                  + "; ".join(f"{cve} [{label}]" for label, cve in gold) + ".")
        target = {"verdict": "affected", "answer": answer, "asserted_cves": cves, "affected_cves": cves}
    else:
        answer = f"The supplied evidence does not establish any CVE for {name} {version}{scope}."
        target = {"verdict": "insufficient_evidence", "answer": answer, "asserted_cves": [], "affected_cves": []}
    content = json.dumps(target, ensure_ascii=False)
    if parse_answer(content).error:
        raise ValueError(f"Generated target is invalid for {name} {version}")
    question = rng.choice(QUESTIONS[kind]).format(name=name, version=version, year=year, severity=severity)
    user = USER_TEMPLATE.format(question=question, context="\n\n---\n\n".join(blocks))
    return {
        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user},
                     {"role": "assistant", "content": content}],
        "metadata": {"product_id": records[0].product_id, "version": version, "question_type": kind,
                     "gold_affected": cves, "evidence_map": evidence, "n_blocks": len(blocks)},
    }


def build(by_product, overview, holdout, per_product: int, seed: int, max_chars: int, val_share: float) -> dict[str, list[dict]]:
    rng = random.Random(seed)
    out = {"train": [], "validation": []}
    for product, records in sorted(by_product.items()):
        name = records[0].display_name
        versions = [v for v in candidate_versions(records) if (name.casefold(), branch(v)) not in holdout
                    and (product.casefold(), branch(v)) not in holdout]
        if not versions:
            print(f"{product}: no training versions left after holding out benchmark branches")
            continue
        rng.shuffle(versions)
        cut = max(1, int(len(versions) * val_share)) if len(versions) > 1 else 0
        for split, pool, count in (("validation", versions[:cut], int(per_product * val_share)),
                                   ("train", versions[cut:] or versions, per_product)):
            made, attempts = 0, 0
            while made < count and pool and attempts < count * 20:
                attempts += 1
                row = make_row(rng, name, records, overview, rng.choice(pool), max_chars)
                if row:
                    out[split].append(row)
                    made += 1
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--structured", type=Path, action="append", required=True)
    parser.add_argument("--chunks", type=Path, action="append", default=[])
    parser.add_argument("--holdout-gold", type=Path, nargs="+", required=True, help="Version Gold answers.csv files")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--per-product", type=int, default=400)
    parser.add_argument("--max-chars", type=int, default=12000)
    parser.add_argument("--val-share", type=float, default=0.1)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()
    if args.output.exists():
        parser.error(f"Output directory already exists: {args.output}")
    by_product, overview = load_records(args.structured, args.chunks)
    held = holdout_branches(args.holdout_gold)
    dataset = build(by_product, overview, held, args.per_product, args.seed, args.max_chars, args.val_share)
    args.output.mkdir(parents=True)
    for split, rows in dataset.items():
        with (args.output / f"{split}.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
            handle.writelines(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
        empty = sum(not r["metadata"]["gold_affected"] for r in rows)
        print(f"{split}: {len(rows)} rows ({empty} with empty gold); held-out branches: {sorted(held)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

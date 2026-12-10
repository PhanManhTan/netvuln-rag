"""Build English SFT conversations from cited cases and normalized CVE facts."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from data_pipeline.schemas import VulnerabilityRecord
from rag.generation.answers import find_citation_ids, parse_answer
from rag.identifiers import find_cve_ids


SPLITS = ("train", "validation", "test")
SOURCE_LINE = re.compile(r"^\[(S\d+)\] Source: (https?://\S+)$", re.MULTILINE)
CASE_VERDICTS = {"affected", "not_affected", "insufficient_evidence"}
FACT_SYSTEM = (
    "Answer in English from the supplied CVE evidence. Cite the supporting excerpt by its ID. "
    "Return one JSON object with verdict set to answered, an answer, and asserted_cves."
)


@dataclass(frozen=True)
class SeedCase:
    row: dict
    inventory: str
    evidence: str
    verdict: str


def read_rows(path: Path) -> list[dict]:
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{number}: invalid JSON") from exc
        if not isinstance(row, dict):
            raise ValueError(f"{path}:{number}: expected a JSON object")
        rows.append(row)
    if not rows:
        raise ValueError(f"No rows in {path}")
    return rows


def parse_seed(row: dict, split: str) -> SeedCase:
    metadata = row["metadata"]
    case_id = metadata["case_id"]
    system, user, target = row["messages"]
    if [message["role"] for message in (system, user, target)] != ["system", "user", "assistant"]:
        raise ValueError(f"{case_id}: expected system, user and assistant messages")
    if metadata["split"] != split:
        raise ValueError(f"{case_id}: metadata split differs from its file")
    question, inventory = user["content"].split("\n\n", 1)
    inventory, evidence = inventory.split("\n\nEvidence:\n", 1)
    if not question.startswith("Question: ") or not inventory.startswith("Device inventory"):
        raise ValueError(f"{case_id}: expected Question, Device inventory and Evidence sections")
    cve = metadata["cve_id"]
    if cve not in find_cve_ids(user["content"]):
        raise ValueError(f"{case_id}: the case CVE must appear in the prompt")

    answer = parse_answer(target["content"])
    source_entries = metadata["evidence_sources"]
    source_map = {source["id"]: source["url"] for source in source_entries}
    evidence_sources = SOURCE_LINE.findall(evidence)
    evidence_map = dict(evidence_sources)
    cited = find_citation_ids(answer.answer)
    if (
        answer.error
        or answer.verdict not in CASE_VERDICTS
        or len(source_map) != len(source_entries)
        or len(evidence_map) != len(evidence_sources)
        or source_map != evidence_map
        or not cited
        or not cited <= source_map.keys()
        or {source_map[tag] for tag in cited} != set(metadata["expected_source_urls"])
        or not set(find_cve_ids(answer.answer)) <= set(find_cve_ids(evidence))
    ):
        raise ValueError(f"{case_id}: invalid answer envelope or source references")
    return SeedCase(row, inventory, evidence, answer.verdict)


def user_message(question: str, inventory: str, evidence: str) -> dict[str, str]:
    return {"role": "user", "content": f"Question: {question}\n\n{inventory}\n\nEvidence:\n{evidence}"}


def assistant_message(verdict: str, answer: str, cves: list[str]) -> dict[str, str]:
    payload = {"verdict": verdict, "answer": answer, "asserted_cves": cves}
    return {"role": "assistant", "content": json.dumps(payload, ensure_ascii=False)}


def derived_case(case: SeedCase, task: str, messages: list[dict], **extra: object) -> dict:
    metadata = case.row["metadata"]
    return {
        "messages": messages,
        "metadata": {
            **metadata,
            "case_id": f"{metadata['case_id']}:{task}",
            "base_case_id": metadata["case_id"],
            "question_origin": "generated_from_project_case",
            "question_source": None,
            "task": task,
            **extra,
        },
    }


def expand_cases(cases: list[SeedCase]) -> list[dict]:
    rows = []
    by_evidence: dict[tuple[str, str, str, str], list[SeedCase]] = defaultdict(list)
    for case in cases:
        metadata = case.row["metadata"]
        cve = metadata["cve_id"]
        system, _, target = case.row["messages"]
        user = user_message(
            f"What does the observed inventory tell us about {cve}, and which evidence supports that conclusion?",
            case.inventory,
            case.evidence,
        )
        rows.append(derived_case(case, "explain_evidence", [system, user, target]))
        by_evidence[(cve, metadata["product_id"], system["content"], case.evidence)].append(case)

    missing_inventory = set()
    for (cve, product, _, evidence), group in by_evidence.items():
        representatives: dict[str, SeedCase] = {}
        for case in group:
            representatives.setdefault(case.verdict, case)
        for case in group:
            system, original_user, target = case.row["messages"]
            for new_verdict, updated in representatives.items():
                if new_verdict == case.verdict:
                    continue
                updated_user = user_message(
                    f"We collected the inventory again. What is the status of {cve} for the updated device state below?",
                    updated.inventory,
                    evidence,
                )
                rows.append(derived_case(
                    case,
                    f"follow_up_{new_verdict}",
                    [system, original_user, target, updated_user, updated.row["messages"][-1]],
                    follow_up_case_id=updated.row["metadata"]["case_id"],
                    expected_source_urls=updated.row["metadata"]["expected_source_urls"],
                ))

        if (product, cve) not in missing_inventory:
            missing_inventory.add((product, cve))
            case = group[0]
            source = case.row["metadata"]["evidence_sources"][0]
            user = user_message(
                f"Can you confirm whether {cve} applies to a device in this network?",
                "Device inventory: No device, component or running version was provided.",
                evidence,
            )
            answer = assistant_message(
                "insufficient_evidence",
                f"The reference describes the vulnerability. [{source['id']}] "
                "Provide the target device, affected component and its running version before assessing this device.",
                [],
            )
            rows.append(derived_case(
                case, "missing_inventory", [case.row["messages"][0], user, answer],
                expected_source_urls=[source["url"]],
                inventory_origin="missing",
            ))
    return rows


def fact_rows(record: VulnerabilityRecord) -> list[dict]:
    source = next((source for source in record.sources if source.authority == "nvd"), None)
    if source is None:
        return []

    cve, product = record.vulnerability_id, record.display_name
    facts: list[tuple[str, str, str, str]] = []
    metrics = record.cvss or {}
    score = metrics.get("score")
    if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
        version = metrics.get("version") or "unspecified"
        severity = metrics.get("severity")
        rating = f" ({severity})" if severity else ""
        value = f"CVSS {version} base score {score:g}/10{rating}"
        facts.append(("severity", f"What severity score does the record give for {cve}?", value, f"{cve} has a {value}."))
    weaknesses = sorted({weakness for weakness in record.weaknesses if re.fullmatch(r"CWE-\d+", weakness)})
    if weaknesses:
        value = ", ".join(weaknesses)
        facts.append(("weakness", f"Which CWE classifications are recorded for {cve}?", value, f"The record lists {value} for {cve}."))
    try:
        published = date.fromisoformat((record.published or "")[:10]).isoformat()
    except ValueError:
        published = None
    if published:
        facts.append((
            "publication", f"When was {cve} published, for the review timeline?",
            f"Publication date {published}", f"The recorded publication date for {cve} is {published}.",
        ))

    return [
        {
            "messages": [
                {"role": "system", "content": FACT_SYSTEM},
                user_message(
                    question,
                    "Device inventory: This question asks about the advisory record.",
                    f"[S1] Source: {source.url}\n{cve} ({product}): {evidence}.",
                ),
                assistant_message("answered", f"{answer} [S1]", [cve]),
            ],
            "metadata": {
                "case_id": f"{record.record_id}:{task}",
                "product_id": record.product_id,
                "cve_id": cve,
                "split": "train",
                "task": task,
                "inventory_origin": "not_required",
                "question_origin": "generated_from_normalized_cve",
                "expected_source_urls": [source.url],
                "evidence_sources": [{"id": "S1", "url": source.url, "origin": "repo_nvd_crawl"}],
            },
        }
        for task, question, evidence, answer in facts
    ]


def build_dataset(seed_dirs: list[Path], records: list[Path]) -> dict[str, list[dict]]:
    cases = {
        split: [
            parse_seed(row, split)
            for directory in seed_dirs
            for row in read_rows(directory / f"{split}.jsonl")
        ]
        for split in SPLITS
    }
    cve_splits: dict[str, str] = {}
    reserved_sources = set()
    for split, rows in cases.items():
        for case in rows:
            for message in case.row["messages"][1:]:
                for cve in find_cve_ids(message["content"]):
                    if cve_splits.setdefault(cve, split) != split:
                        raise ValueError(f"{cve} appears in multiple seed splits")
            if split != "train":
                reserved_sources.update(source["url"] for source in case.row["metadata"]["evidence_sources"])

    dataset = {split: [case.row for case in rows] for split, rows in cases.items()}
    dataset["train"].extend(expand_cases(cases["train"]))
    seen_records = set()
    for path in records:
        for row in read_rows(path):
            record = VulnerabilityRecord.model_validate(row)
            if (
                record.vulnerability_id in cve_splits
                or record.record_id in seen_records
                or any(source.url in reserved_sources for source in record.sources)
            ):
                continue
            seen_records.add(record.record_id)
            dataset["train"].extend(fact_rows(record))

    ids = [row["metadata"]["case_id"] for rows in dataset.values() for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate case ID in the generated dataset")
    return dataset


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed-dir", type=Path, action="append", required=True,
                        help="Directory with train.jsonl, validation.jsonl and test.jsonl; repeat to add another seed set")
    parser.add_argument("--records", type=Path, action="append", default=[],
                        help="Normalized vulnerabilities.jsonl for additional fact questions; may be repeated")
    parser.add_argument("--output", type=Path, required=True,
                        help="New directory for the generated files")
    args = parser.parse_args()
    try:
        if args.output.exists():
            raise ValueError(f"Output directory already exists: {args.output}")
        dataset = build_dataset(args.seed_dir, args.records)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(prefix=".sft-", dir=args.output.parent) as temp:
            staged = Path(temp) / "dataset"
            staged.mkdir()
            for split, rows in dataset.items():
                with (staged / f"{split}.jsonl").open("x", encoding="utf-8", newline="\n") as file:
                    for row in rows:
                        file.write(json.dumps(row, ensure_ascii=False) + "\n")
            staged.rename(args.output)
    except (OSError, TypeError, KeyError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")

    for split, rows in dataset.items():
        counts = Counter(row["metadata"].get("task", "seed") for row in rows)
        unique_cves = len({row["metadata"]["cve_id"] for row in rows})
        print(f"{split}: {len(rows)} rows, {unique_cves} CVEs, {dict(counts)}")
    print(f"Wrote SFT dataset to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

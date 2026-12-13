"""Score saved QA results against a frozen NVD reference."""

from __future__ import annotations

import argparse
import csv
import json
from hashlib import sha256
from pathlib import Path
from statistics import mean
from urllib.parse import urlsplit

from data_pipeline.nvd import cve_url
from evaluation.lab_dataset import read_jsonl
from rag.identifiers import CVE_PATTERN, normalize_dashes


VERSION_LIST_TYPES = {"list_by_version", "list_by_year", "list_by_severity"}
EXTRA_CVE_REASONS = {"wrong", "verified_missing_cpe", "outside_filter"}
VERSION_SOURCE_REVIEW = Path(__file__).with_name("version_gold_source_review.json")


def apply_version_source_review(answers: list[dict], reviews: list[dict]) -> list[dict]:
    """Keep the snapshot membership and attach exclusions for applicability F1."""
    return [
        {**answer, "source_conflicts": {
            review["cve_id"]: review for review in reviews
            if review["product"].casefold() == answer.get("product", "").casefold()
            and review["version"] == answer.get("version")
            and review["cve_id"] in answer["must_include"]
        }} for answer in answers
    ]


def _cve_id(value: str) -> str:
    return normalize_dashes(value.strip()).upper()


def _reference_key(url: str) -> tuple[str, str, str, str] | None:
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or "@" in parsed.netloc:
        return None
    return parsed.netloc.lower(), parsed.path.rstrip("/"), parsed.query, parsed.fragment


def _nvd_references(records: list[dict]) -> dict[str, tuple[str, str, str, str] | None]:
    references = {}
    for row in records:
        record = row.get("cve", row)
        identifier = _cve_id(record["id"])
        if not CVE_PATTERN.fullmatch(identifier) or identifier in references:
            raise ValueError(f"Invalid or duplicate NVD CVE ID: {identifier}")
        references[identifier] = _reference_key(cve_url(identifier))
    return references


def _coverage(required: set[str], found: set[str]) -> dict:
    return {"matched": sorted(required & found), "missing": sorted(required - found)}


def score_qa(answers: list[dict], records: list[dict], results: list[dict], *, retrieval_k: int = 10) -> dict:
    if retrieval_k < 1:
        raise ValueError("retrieval_k must be positive")
    references = _nvd_references(records)
    cases = {}
    for answer in answers:
        case_id = answer["case_id"]
        if case_id in cases:
            raise ValueError(f"Duplicate reference case: {case_id}")
        required = {_cve_id(cve) for cve in answer["must_include"]}
        if unknown := required - references.keys():
            raise ValueError(f"Required CVEs missing from the frozen NVD snapshot in {case_id}: {sorted(unknown)}")
        reasons = answer.get("extra_cve_reasons", {})
        if set(reasons.values()) - EXTRA_CVE_REASONS or required.intersection(reasons) or reasons.keys() - references.keys():
            raise ValueError(f"Inconsistent extra CVE review in {case_id}")
        cases[case_id] = (answer, required, reasons)

    scored = []
    question_ids = set()
    for result in results:
        question_id = result["id"]
        case_id = result["case_id"]
        if question_id in question_ids or case_id not in cases:
            raise ValueError(f"Duplicate result or unknown reference case: {question_id} ({case_id})")
        question_ids.add(question_id)
        answer, required, reasons = cases[case_id]
        conflicts = answer.get("source_conflicts", {})
        f1_required = required - conflicts.keys()
        question_type = answer.get("question_type") or ("cve_lookup" if "cve_id" in answer else answer.get("intent", "other"))
        exported_assertions = result.get("asserted_cves")
        assertions = None if exported_assertions is None else {_cve_id(cve) for cve in exported_assertions}
        prediction_field = "affected_cves" if question_type in VERSION_LIST_TYPES else "asserted_cves"
        exported_predictions = result.get(prediction_field)
        predictions = None if exported_predictions is None else {_cve_id(cve) for cve in exported_predictions}
        expected_verdict = answer.get("expected_verdict") or None
        ranked = result.get("ranked_retrieved_cves")
        top_cves = None if ranked is None else set(list(dict.fromkeys(_cve_id(cve) for cve in ranked))[:retrieval_k])
        matched_refs = set()
        cited = set()
        citation_pairs = set()
        valid_citation_pairs = set()
        references_for_review = []
        for citation in result.get("citations", []):
            identifier = _cve_id(citation.get("vulnerability_id") or "")
            url = citation.get("url") or ""
            url_key = _reference_key(url)
            pair = (identifier, url_key if url_key is not None else url)
            if pair in citation_pairs:
                continue
            citation_pairs.add(pair)
            if identifier:
                cited.add(identifier)
            if identifier not in references:
                reason = "cve_outside_nvd_snapshot" if identifier else "missing_cve"
            elif url_key != references[identifier]:
                reason = "url_not_nvd_detail_for_cve"
            elif identifier in required:
                matched_refs.add(identifier)
                valid_citation_pairs.add(pair)
                continue
            elif reasons.get(identifier) == "verified_missing_cpe":
                valid_citation_pairs.add(pair)
                reason = "verified_missing_cpe"
            else:
                reason = "cve_outside_reference_case"
            references_for_review.append({"cve_id": identifier or None, "url": url, "reason": reason})
        extras = (cited | (predictions or set())) - required
        extra_review = {cve: reasons.get(cve, "needs_review") for cve in sorted(extras)}
        exempt = {cve for cve, reason in reasons.items() if reason == "verified_missing_cpe"}
        scored.append({
            "id": question_id,
            "case_id": case_id,
            "question_type": question_type,
            "required_cves": sorted(required),
            "f1_required_cves": sorted(f1_required),
            "source_conflicts": conflicts,
            "expected_verdict": expected_verdict,
            "verdict_correct": None if expected_verdict is None else result.get("verdict", result.get("response_verdict")) == expected_verdict,
            "asserted_cves": None if assertions is None else _coverage(required, assertions),
            "prediction_field": prediction_field,
            "predicted_cves": sorted(predictions) if predictions is not None else None,
            "cve_set": None if predictions is None or not f1_required else _score_set(f1_required, predictions - exempt - conflicts.keys()),
            "verified_missing_cpe": {
                "eligible": sorted(exempt),
                "predicted": sorted(exempt & (predictions or set())),
            },
            "retrieval": None if top_cves is None or not required else _coverage(required, top_cves),
            "nvd_references": _coverage(required, matched_refs),
            "citation_recall": None if predictions is None or not required else _coverage(required, predictions & matched_refs),
            "citation_links": {"valid": len(valid_citation_pairs), "total": len(citation_pairs)},
            "extra_asserted_cves": None if assertions is None else sorted(assertions - required),
            "extra_cited_cves": sorted(cited - required),
            "extra_cve_review": extra_review,
            "references_for_review": references_for_review,
        })
        if "unverified_cve_candidates" in result:
            review_candidates = {_cve_id(item["vulnerability_id"]) for item in result["unverified_cve_candidates"]}
            scored[-1]["unverified_candidate_coverage"] = {
                "eligible": sorted(exempt),
                "found": sorted(exempt & review_candidates),
                "returned": len(review_candidates),
            }

    grouped = {}
    for row in scored:
        grouped.setdefault(row["question_type"], []).append(row)
    return {
        "summary": _summarize_questions(scored, retrieval_k),
        "by_case": _summarize_cases(scored),
        "by_question_type": {name: _summarize_questions(rows, retrieval_k) for name, rows in sorted(grouped.items())},
        "questions": scored,
    }


def _summarize_cases(scored: list[dict]) -> dict:
    grouped = {}
    for row in scored:
        grouped.setdefault(row["case_id"], []).append(row)
    cases = []
    for case_id, rows in sorted(grouped.items()):
        scores = [(row["cve_set"] or {}).get("f1", 0.0) for row in rows if row["f1_required_cves"]]
        outputs = [row["predicted_cves"] for row in rows]
        comparable = len(outputs) > 1 and all(output is not None for output in outputs)
        cases.append({
            "case_id": case_id,
            "question_type": rows[0]["question_type"],
            "questions": len(rows),
            "mean_f1": mean(scores) if scores else None,
            "all_correct": all(
                bool((row["cve_set"] or {}).get("exact")) if row["f1_required_cves"] else row["verdict_correct"] is True
                for row in rows
            ),
            "paraphrases_same_set": all(output == outputs[0] for output in outputs) if comparable else None,
        })
    comparable = sum(row["paraphrases_same_set"] is not None for row in cases)
    same = sum(row["paraphrases_same_set"] is True for row in cases)
    scores = [row["mean_f1"] for row in cases if row["mean_f1"] is not None]
    return {
        "cases": len(cases), "all_correct": sum(row["all_correct"] for row in cases),
        "macro_f1": mean(scores) if scores else None,
        "paraphrase_consistency": {"same": same, "comparable": comparable, "rate": same / comparable if comparable else None},
        "rows": cases,
    }


def _score_set(required: set[str], predicted: set[str]) -> dict:
    matched = len(required & predicted)
    return {
        "precision": matched / len(predicted) if predicted else 0.0,
        "recall": matched / len(required),
        "f1": 2 * matched / (len(required) + len(predicted)),
        "exact": required == predicted,
    }


def _summarize_questions(scored: list[dict], retrieval_k: int) -> dict:
    eligible = [row for row in scored if row["required_cves"]]
    sets = [row["cve_set"] for row in eligible if row["cve_set"] is not None]
    cve_sets_expected = sum(bool(row["f1_required_cves"]) for row in eligible)
    set_metrics = ("precision", "recall", "f1")
    verdicts = [row["verdict_correct"] for row in scored if row["verdict_correct"] is not None]
    citation_links = sum(row["citation_links"]["total"] for row in eligible)
    valid_links = sum(row["citation_links"]["valid"] for row in eligible)
    retrieval_recalls = [
        len(row["retrieval"]["matched"]) / len(row["required_cves"])
        for row in eligible if row["retrieval"] is not None
    ]
    missing_cpe_eligible = {cve for row in scored for cve in row["verified_missing_cpe"]["eligible"]}
    missing_cpe_found = {cve for row in scored for cve in row["verified_missing_cpe"]["predicted"]}
    summary = {
        "results": len(scored),
        "questions_requiring_cves": len(eligible),
        "asserted_cves": _summarize_coverage(eligible, "asserted_cves"),
        "nvd_references": _summarize_coverage(eligible, "nvd_references"),
        "macro_cve": {name: mean(row[name] for row in sets) if sets else None for name in set_metrics},
        "end_to_end_macro_cve": {
            name: sum(row[name] for row in sets) / cve_sets_expected if cve_sets_expected else None
            for name in set_metrics
        },
        "cve_set_questions_eligible": cve_sets_expected,
        "cve_set_questions_missing_prediction": cve_sets_expected - len(sets),
        "cve_set_questions_scored": len(sets),
        "cve_set_exact_questions": sum(row["exact"] for row in sets),
        "cve_set_questions_with_errors": sum(not row["exact"] for row in sets),
        "verified_missing_cpe": {
            "found": len(missing_cpe_found),
            "total": len(missing_cpe_eligible),
            "found_cves": sorted(missing_cpe_found),
        },
        "retrieval_recall_at_k": {
            "k": retrieval_k,
            "macro_recall": mean(retrieval_recalls) if retrieval_recalls else None,
            **_summarize_coverage(eligible, "retrieval"),
        },
        "citation_recall": _summarize_coverage(eligible, "citation_recall"),
        "citation_precision": {"valid": valid_links, "total": citation_links, "precision": valid_links / citation_links if citation_links else None},
        "verdict": {"correct": sum(verdicts), "total": len(verdicts)},
        "questions_with_extras": sum(bool(row["extra_cve_review"] or row["extra_asserted_cves"]) for row in scored),
        "questions_with_references_for_review": sum(bool(row["references_for_review"]) for row in scored),
    }
    candidate_checks = [row["unverified_candidate_coverage"] for row in scored if "unverified_candidate_coverage" in row]
    if candidate_checks:
        candidate_eligible = {cve for row in candidate_checks for cve in row["eligible"]}
        candidate_found = {cve for row in candidate_checks for cve in row["found"]}
        summary["unverified_candidate_coverage"] = {
            "found": len(candidate_found), "total": len(candidate_eligible), "found_cves": sorted(candidate_found),
            "average_candidates_per_question": mean(row["returned"] for row in candidate_checks),
        }
    return summary


def _summarize_coverage(eligible: list[dict], measure: str) -> dict:
    checks = [row[measure] for row in eligible if row[measure] is not None]
    matched = sum(len(check["matched"]) for check in checks)
    required = matched + sum(len(check["missing"]) for check in checks)
    return {
        "questions_scored": len(checks),
        "questions_unscored": len(eligible) - len(checks),
        "complete_questions": sum(not check["missing"] for check in checks),
        "matched_cve_occurrences": matched,
        "scored_cve_occurrences": required,
        "coverage": matched / required if required else None,
    }


def read_answers(path: Path) -> list[dict]:
    if path.suffix.lower() != ".csv":
        return read_jsonl(path)
    with path.open(encoding="utf-8-sig", newline="") as input_file:
        answers = list(csv.DictReader(input_file))
    for row in answers:
        row["must_include"] = json.loads(row["must_include"])
        if "extra_cve_reasons" in row:
            row["extra_cve_reasons"] = json.loads(row["extra_cve_reasons"] or "{}")
    return answers


def read_nvd_records(path: Path) -> list[dict]:
    if path.suffix.lower() == ".json":
        return json.loads(path.read_text(encoding="utf-8"))["vulnerabilities"]
    return read_jsonl(path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--answers", required=True, type=Path, help="Frozen QA answer keys (CSV or JSONL)")
    parser.add_argument("--nvd", required=True, type=Path, help="Frozen NVD API response (JSON) or CVE records (JSONL)")
    parser.add_argument("--results", required=True, type=Path, help="Saved question results (JSONL)")
    parser.add_argument("--retrieval-k", type=int, default=10, help="Distinct CVE cutoff for retrieval recall")
    parser.add_argument("--version-source-review", type=Path, help="Optional source conflicts to exclude from version F1")
    parser.add_argument("--output", type=Path, help="Write the summary and per-question review records (JSON)")
    args = parser.parse_args()
    paths = {"answers": args.answers, "nvd": args.nvd, "results": args.results}
    answers = read_answers(args.answers)
    if args.version_source_review:
        paths["version_source_review"] = args.version_source_review
        answers = apply_version_source_review(answers, json.loads(args.version_source_review.read_bytes()))
    report = score_qa(answers, read_nvd_records(args.nvd), read_jsonl(args.results),
                      retrieval_k=args.retrieval_k)
    report["inputs_sha256"] = {name: sha256(path.read_bytes()).hexdigest() for name, path in paths.items()}
    if args.output:
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, ensure_ascii=False, indent=2)
            output.write("\n")
    print(json.dumps({**report["summary"], "by_question_type": report["by_question_type"]}, indent=2))


if __name__ == "__main__":
    main()

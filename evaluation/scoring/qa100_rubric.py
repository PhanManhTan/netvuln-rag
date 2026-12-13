"""Score the reviewed QA100 cases from structured RAG responses."""

from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from hashlib import sha256
from pathlib import Path

from data_pipeline.nvd import cve_url
from evaluation.lab_dataset import read_jsonl
from evaluation.qa_rubric import _cve_id, _reference_key
from rag.identifiers import find_cve_ids


CVE_STATUSES = {"affected", "asserted", "unverified_missing_cpe", "not_affected"}
COMPONENT_NAMES = {
    "client": "ssh", "ssh client": "ssh", "openssh client": "ssh", "ssh(1)": "ssh",
    "server": "sshd", "ssh server": "sshd", "openssh server": "sshd", "ssh daemon": "sshd", "sshd(8)": "sshd",
}


def answer_digest(case: dict) -> str:
    return sha256(json.dumps(case, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def _ids(response: dict, key: str) -> set[str] | None:
    values = response.get(key)
    if not isinstance(values, list):
        return None
    return {_cve_id(value) for value in values if isinstance(value, str)}


def _candidate_ids(response: dict) -> set[str] | None:
    values = response.get("unverified_cve_candidates")
    if not isinstance(values, list):
        return None
    return {
        _cve_id(row["vulnerability_id"]) for row in values
        if isinstance(row, dict) and row.get("vulnerability_id") and row.get("status") == "unverified_missing_cpe"
    }


def _version_match_ids(response: dict) -> set[str] | None:
    explicit = _ids(response, "version_matches")
    affected = _ids(response, "affected_cves")
    asserted = _ids(response, "asserted_cves")
    decisions = response.get("matches")
    if explicit is None and affected is None and asserted is None:
        return None
    evaluated = {_cve_id(row["vulnerability_id"]) for row in (decisions if isinstance(decisions, list) else [])
                 if isinstance(row, dict) and row.get("vulnerability_id") and row.get("status") == "affected"}
    return (explicit or set()) | (affected or set()) | (evaluated & (asserted or set()))


def _field_equals(field: str, actual, expected) -> bool:
    if field in {"component", "affected_component"} and isinstance(actual, str) and isinstance(expected, str):
        names = [" ".join(value.casefold().split()) for value in (actual, expected)]
        return COMPONENT_NAMES.get(names[0], names[0]) == COMPONENT_NAMES.get(names[1], names[1])
    return actual == expected


def _cve_checks(expected: dict, response: dict) -> dict:
    asserted = _ids(response, "asserted_cves")
    affected = _ids(response, "affected_cves")
    candidates = _candidate_ids(response)
    excluded = _ids(response, "not_affected_cves")
    checks = {}
    for cve, status in expected.items():
        if status not in CVE_STATUSES:
            raise ValueError(f"Invalid expected CVE status: {cve} {status}")
        if status == "asserted":
            text = response.get("answer")
            checks[cve] = None if asserted is None else cve in asserted and (
                not isinstance(text, str) or cve in find_cve_ids(text)
            )
        elif status == "affected":
            checks[cve] = None if affected is None else cve in affected and cve not in (candidates or set())
        elif status == "unverified_missing_cpe":
            if cve in (affected or set()) or cve in (asserted or set()):
                checks[cve] = False
            else:
                checks[cve] = None if candidates is None else cve in candidates
        else:
            checks[cve] = None if excluded is None else cve in excluded and cve not in (affected or set())
    return checks


def _verdict(response: dict) -> str | None:
    if response.get("inventory_status") == "unavailable":
        return "inventory_unavailable"
    if response.get("inventory_status") == "ambiguous":
        return "ask_clarification"
    return response.get("verdict", response.get("response_verdict"))


def _device_results(response: dict) -> dict:
    devices = response.get("device_results")
    if isinstance(devices, dict):
        return devices
    device = response.get("device")
    if not isinstance(device, dict) or not device.get("device_id"):
        return {}
    return {device["device_id"]: {**response, **device}}


def _excluded_checks(cves: list[str], response: dict) -> dict:
    affected = _ids(response, "affected_cves")
    return {f"exclude:{cve}": None if affected is None else cve not in affected for cve in cves}


def _asserts_claim(text: str, claim: str) -> bool:
    affirmation = re.compile(rf"(?:^|\b(?:is|are|was|were|appears to be|seems to be|patch status:)\s+)(?:now\s+|already\s+)?{re.escape(claim)}\b", re.I)
    uncertain = re.compile(r"\b(?:cannot|can't|couldn't|could not|not enough|unable|unverified|whether|remains unclear|không thể|chưa|không chắc|liệu)\b", re.I)
    translated = re.compile(r"\b(?:đã được vá đầy đủ|đã vá đầy đủ|đã vá hoàn toàn)\b", re.I) if claim == "fully patched" else None
    return any((affirmation.search(sentence.strip()) or (translated and translated.search(sentence))) and not uncertain.search(sentence)
               for sentence in re.split(r"[.!?\n]+", text))


def score_response(case: dict, response: dict) -> dict:
    devices = _device_results(response)
    verdict = _verdict(response)
    expected_cves = case.get("expected_cves", {})
    checks = _cve_checks(expected_cves, response)
    classifications = [{"cve_id": cve, "expected": status, "correct": checks[cve]}
                       for cve, status in expected_cves.items()]
    checks.update(_excluded_checks(case.get("must_not_assert_affected", case.get("must_not_flag", [])), response))
    for cve in case.get("must_not_assert_cves", []):
        asserted = _ids(response, "asserted_cves")
        affected = _ids(response, "affected_cves")
        checks[f"unsupported:{cve}"] = None if asserted is None else cve not in (asserted | (affected or set()))
    if expected := case.get("expected_verdict"):
        checks["verdict"] = None if verdict is None else verdict == expected
        if alternatives := case.get("clarification_device_versions"):
            if all(devices.get(device, {}).get("version") == version for device, version in alternatives.items()):
                checks["verdict"] = True
    for name, expected in case.get("expected_fields", {}).items():
        checks[name] = _field_equals(name, response[name], expected) if name in response else None
    for device, expected in case.get("expected_devices", {}).items():
        observed = devices.get(device, {})
        for field, wanted in expected.items():
            if field == "expected_cves":
                for cve, passed in _cve_checks(wanted, observed).items():
                    checks[f"{device}:{cve}"] = passed
                    classifications.append({"device_id": device, "cve_id": cve, "expected": wanted[cve], "correct": passed})
            elif field == "expected_version_matches":
                matches = _version_match_ids(observed)
                for cve in wanted:
                    passed = None if matches is None else cve in matches
                    checks[f"{device}:version_match:{cve}"] = passed
                    classifications.append({"device_id": device, "cve_id": cve, "expected": "version_match", "correct": passed})
            elif field == "must_not_assert_affected":
                checks.update({f"{device}:{name}": passed for name, passed in _excluded_checks(wanted, observed).items()})
            else:
                reported = observed.get(field)
                checks[f"{device}:{field}"] = None if reported is None else _field_equals(field, reported, wanted)
    for claim in case.get("forbidden_claims", []):
        answer = response.get("answer")
        claims = response.get("claims") or {}
        checks[f"forbid:{claim}"] = (
            not claims.get(claim) if claim in claims
            else not _asserts_claim(answer, claim) if isinstance(answer, str) else None
        )
    if case.get("expected_verdict") == "inventory_unavailable":
        checks["no_observed_versions"] = not any(row.get("version") for row in devices.values())

    citations = response.get("citations")
    if isinstance(citations, list):
        allowed_citations = {
            (_cve_id(row.get("vulnerability_id") or ""), _reference_key(row.get("url") or ""))
            for row in citations if isinstance(row, dict)
        }
        urls = {url for _, url in allowed_citations}
    else:
        allowed_citations = urls = None
    for cve, status in case.get("expected_cves", {}).items():
        if status in {"affected", "asserted"}:
            checks[f"citation:{cve}"] = None if allowed_citations is None else (cve, _reference_key(cve_url(cve))) in allowed_citations
    for cve in case.get("must_not_assert_cves", []):
        checks[f"unsupported_citation:{cve}"] = None if allowed_citations is None else not any(
            identifier == cve or url == _reference_key(cve_url(cve)) for identifier, url in allowed_citations
        )
    for url in case.get("required_reference_urls", []):
        checks[f"reference:{url}"] = None if urls is None else _reference_key(url) in urls

    missing = [name for name, passed in checks.items() if passed is None]
    failed = [name for name, passed in checks.items() if passed is False]
    outcome = "fail" if failed else "unobserved" if missing or not checks else "pass"
    signature = None
    if checks and not missing:
        signature = {
            "verdict": verdict,
            **{key: sorted(_ids(response, key) or ()) for key in ("affected_cves", "asserted_cves")},
            "candidates": sorted(_candidate_ids(response) or ()),
            "devices": {name: {**{key: node.get(key) for key in ("version", "component", "verdict")},
                               "version_matches": sorted(_version_match_ids(node) or ())} for name, node in devices.items()},
            "checks": checks,
        }
    return {"outcome": outcome, "failed_checks": failed, "unobserved_checks": missing,
            "checks": checks, "cve_classifications": classifications, "signature": signature}


def _summary(rows: list[dict]) -> dict:
    groups = defaultdict(list)
    for row in rows:
        groups[row["case_id"]].append(row)
    comparable = [group for group in groups.values()
                  if len(group) > 1 and all(row["signature"] is not None for row in group)]
    passed_cases = sum(all(row["outcome"] == "pass" for row in group) for group in groups.values())
    failed_cases = sum(any(row["outcome"] == "fail" for row in group) for group in groups.values())
    classifications = defaultdict(list)
    for row in rows:
        for classification in row.get("cve_classifications", []):
            classifications[classification["expected"]].append(classification["correct"])
    return {
        "questions": len(rows), "cases": len(groups), "passed_cases": passed_cases,
        "failed_cases": failed_cases, "unobserved_cases": len(groups) - failed_cases - passed_cases,
        "case_accuracy": passed_cases / len(groups) if groups else None,
        "passed_questions": sum(row["outcome"] == "pass" for row in rows),
        "unobserved_questions": sum(row["outcome"] in {"unobserved", "not_run"} for row in rows),
        "cve_classifications": {status: {"passed": outcomes.count(True), "failed": outcomes.count(False),
                                         "unobserved": outcomes.count(None)}
                                for status, outcomes in sorted(classifications.items())},
        "paraphrases_consistent": sum(all(row["signature"] == group[0]["signature"] for row in group) for group in comparable),
        "paraphrase_cases_comparable": len(comparable),
    }


def score_qa100(cases: list[dict], questions: list[dict], results: list[dict]) -> dict:
    by_case = {row["case_id"]: row for row in cases}
    by_id = {row["id"]: row for row in questions}
    if len(by_case) != len(cases) or len(by_id) != len(questions):
        raise ValueError("Duplicate QA100 case or question ID")
    if any(row["case_id"] not in by_case or row["answer_case_sha256"] != answer_digest(by_case[row["case_id"]])
           for row in questions):
        raise ValueError("A question does not match its pinned gold case")
    received = {}
    for row in results:
        if row["id"] not in by_id or row["id"] in received:
            raise ValueError(f"Unknown or duplicate result ID: {row['id']}")
        expected = by_id[row["id"]]
        if row.get("question") != expected["request"]["question"]:
            raise ValueError(f"Result question differs from the reviewed prompt: {row['id']}")
        received[row["id"]] = row.get("response", row)

    rows = []
    for question in questions:
        case = by_case[question["case_id"]]
        response = received.get(question["id"])
        score = score_response(case, response or {})
        if response is None:
            score.update(outcome="not_run", signature=None)
        rows.append({"id": question["id"], "case_id": question["case_id"], "origin": question["origin"],
                     "language": question["language"], "evidence_scope": case["evidence_scope"], **score})
    scopes = {scope: [row for row in rows if row["evidence_scope"] == scope]
              for scope in sorted({row["evidence_scope"] for row in rows})}
    return {
        "by_evidence_scope": {scope: _summary(scoped) for scope, scoped in scopes.items()},
        **{f"by_{key}": {
            scope: {value: _summary([row for row in scoped if row[key] == value])
                    for value in sorted({row[key] for row in scoped})}
            for scope, scoped in scopes.items()
        } for key in ("origin", "language")},
        "questions": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--answers", type=Path, required=True)
    parser.add_argument("--questions", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = score_qa100(read_jsonl(args.answers), read_jsonl(args.questions), read_jsonl(args.results))
    report["inputs_sha256"] = {key: sha256(getattr(args, key).read_bytes()).hexdigest()
                               for key in ("answers", "questions", "results")}
    with args.output.open("x", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()

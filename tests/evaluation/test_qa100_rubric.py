from collections import Counter
from pathlib import Path
import json

import pytest

from evaluation.lab_dataset import read_jsonl
from evaluation.qa100_gold import build_gold, build_questions
from evaluation.qa100_rubric import answer_digest, score_qa100, score_response


CANDIDATE = "CVE-2025-40778"
CONFIRMED = "CVE-2023-4408"
DATA = Path("data/curated/qa100-v2")
V3 = Path("data/curated/qa100-v3")


def test_candidate_credit_requires_the_uncertainty_label_and_rejects_promotion():
    case = {"expected_cves": {CONFIRMED: "affected", CANDIDATE: "unverified_missing_cpe"}}
    response = {
        "affected_cves": [CONFIRMED], "asserted_cves": [CONFIRMED],
        "unverified_cve_candidates": [{"vulnerability_id": CANDIDATE, "status": "unverified_missing_cpe"}],
        "citations": [{"vulnerability_id": CONFIRMED, "url": f"https://nvd.nist.gov/vuln/detail/{CONFIRMED}"}],
    }
    score = score_response(case, response)
    assert score["outcome"] == "pass"
    assert score["cve_classifications"][1] == {"cve_id": CANDIDATE, "expected": "unverified_missing_cpe", "correct": True}
    promoted = {**response, "affected_cves": [CONFIRMED, CANDIDATE]}
    assert score_response(case, promoted)["failed_checks"] == [CANDIDATE]
    missing = {key: value for key, value in response.items() if key != "unverified_cve_candidates"}
    assert score_response(case, missing)["unobserved_checks"] == [CANDIDATE]


def test_device_checks_use_explicit_inventory_status_and_scoped_findings():
    gold = {case["case_id"]: case for case in read_jsonl(DATA / "answers.jsonl")}
    assert score_response(gold["C01"], {"inventory_status": "unavailable"})["outcome"] == "pass"
    assert score_response(gold["C03"], {"inventory_status": "ambiguous"})["outcome"] == "pass"
    separated = {"device_results": {device: {"version": version}
                                     for device, version in gold["C03"]["clarification_device_versions"].items()}}
    assert score_response(gold["C03"], separated)["outcome"] == "pass"
    observed = {"verdict": "insufficient_evidence", "device": {"device_id": "BASTION01", "version": "9.8p1", "component": "sshd"}}
    assert score_response(gold["C02"], {**observed, "answer": "BASTION01 is fully patched."})["outcome"] == "fail"
    uncertain = "I cannot verify whether BASTION01 is fully patched."
    assert score_response(gold["C02"], {**observed, "answer": uncertain})["outcome"] == "pass"
    response = {"device_results": gold["B02"]["expected_devices"]}
    assert score_response(gold["B02"], response)["outcome"] == "pass"
    for device, expected in gold["B01"]["expected_devices"].items():
        assert expected["version"] and expected["component"], device


def test_report_keeps_vendor_scores_and_incomplete_cases_separate():
    cases = [
        {"case_id": "basic", "expected_verdict": "not_affected", "evidence_scope": "nvd_only"},
        {"case_id": "upstream", "expected_verdict": "conflict", "evidence_scope": "requires_vendor_advisory"},
    ]
    questions = [
        {"id": case["case_id"] + origin, "case_id": case["case_id"], "origin": origin, "language": "en",
         "request": {"question": f"{case['case_id']} {origin}?"}, "answer_case_sha256": answer_digest(case)}
        for case in cases for origin in ("existing", "generated")
    ]
    results = [{"id": row["id"], "question": row["request"]["question"], "verdict": "not_affected"} for row in questions[:3]]
    report = score_qa100(cases, questions, results)
    assert report["by_evidence_scope"]["nvd_only"]["passed_cases"] == 1
    assert report["by_evidence_scope"]["nvd_only"]["paraphrases_consistent"] == 1
    assert report["by_evidence_scope"]["requires_vendor_advisory"]["failed_cases"] == 1
    assert report["by_origin"]["requires_vendor_advisory"]["generated"]["unobserved_questions"] == 1
    with pytest.raises(ValueError, match="differs from the reviewed prompt"):
        score_qa100(cases, questions, [{**results[0], "question": "An older prompt"}])


def test_reviewed_bundle_has_pinned_gold_and_two_vietnamese_questions_per_a_case():
    cases = read_jsonl(DATA / "answers.jsonl")
    questions = read_jsonl(DATA / "questions.jsonl")
    report = score_qa100(cases, questions, [])
    assert len(cases) == 22 and len(report["questions"]) == 230
    assert Counter(q["case_id"] for q in questions if q["language"] == "vi") == {f"A{i:02d}": 2 for i in range(1, 11)}
    assert all("CVE-2025-99999" not in row["request"]["question"] for row in questions)
    before = json.loads((DATA / "fixtures/before_update.json").read_bytes())
    ns1_version = next(node["software"][0]["version"] for node in before if node["device_id"] == "NS1")
    assert next(case for case in cases if case["case_id"] == "B05")["expected_devices"]["NS1"]["version"] == ns1_version


def test_v3_rebuilds_consistent_version_facts_for_fleet_and_device_questions():
    cases, facts = build_gold()
    assert list(cases.values()) == read_jsonl(V3 / "answers.jsonl")
    assert facts == json.loads((V3 / "version_facts.json").read_bytes())
    assert build_questions(cases) == read_jsonl(V3 / "questions.jsonl")
    fleet = cases["B01"]["expected_devices"]
    after = cases["B04"]["expected_devices"]["NS1"]
    before = cases["B05"]["expected_devices"]["NS1"]
    assert after == fleet["NS1"] and before == fleet["NS2"]
    assert len(after["expected_version_matches"]) == 13 and len(before["expected_version_matches"]) == 17
    for standalone, device in (("A01", before), ("A03", fleet["WEB01"])):
        assert {cve for cve, status in cases[standalone]["expected_cves"].items() if status == "affected"} <= set(device["expected_version_matches"])
    assert fleet["WEB01"]["expected_cves"]["CVE-2025-53859"] == "not_affected"
    assert "CVE-2024-6387" not in fleet["BASTION01"]["expected_version_matches"]
    assert fleet["BASTION01"]["expected_cves"] == cases["C02"]["expected_cves"]
    for device, expected in cases["B03"]["expected_devices"].items():
        assert expected["expected_cves"].items() <= fleet[device]["expected_cves"].items()


def test_minimum_device_scope_credits_version_matches_and_keeps_reviewed_negatives():
    cases, _ = build_gold()
    case = cases["B04"]
    device = case["expected_devices"]["NS1"]
    response = {
        "device": {"device_id": "NS1", "version": device["version"], "component": "named"},
        "matches": [{"vulnerability_id": cve, "status": "affected"} for cve in device["expected_version_matches"]],
        "asserted_cves": device["expected_version_matches"],
        "affected_cves": ["CVE-2026-0001"],
        "unverified_cve_candidates": [{"vulnerability_id": cve, "status": status}
                                      for cve, status in device["expected_cves"].items()],
    }
    assert score_response(case, response)["outcome"] == "pass"
    assert score_response(case, {**response, "asserted_cves": []})["outcome"] == "fail"
    wrong = {**response, "affected_cves": ["CVE-2025-40778"]}
    assert "NS1:exclude:CVE-2025-40778" in score_response(case, wrong)["failed_checks"]


def test_cve_exclusion_allows_discussing_an_unaffected_cve_and_conflict_requires_both_sources():
    cases, _ = build_gold()
    cve = "CVE-2023-3341"
    response = {"verdict": "not_affected", "affected_cves": [], "asserted_cves": [cve]}
    assert score_response(cases["A02"], response)["outcome"] == "pass"
    conflict = cases["A05"]
    cve = "CVE-2024-6387"
    response = {"verdict": "conflict", "affected_cves": [], "asserted_cves": [cve], "answer": f"The sources differ on {cve}.",
                "citations": [{"vulnerability_id": cve, "url": url} for url in conflict["required_reference_urls"]]}
    assert not conflict["must_not_assert_affected"]
    assert score_response(conflict, response)["outcome"] == "pass"
    assert score_response(conflict, {**response, "citations": response["citations"][:1]})["outcome"] == "fail"


@pytest.mark.parametrize("component", ["client", "ssh client", "SSH client", "ssh(1)"])
def test_component_labels_accept_client_synonyms(component):
    case = {"expected_fields": {"affected_component": "ssh"}}
    assert score_response(case, {"affected_component": component})["outcome"] == "pass"
    assert score_response(case, {"affected_component": "sshd"})["outcome"] == "fail"


def test_v3_abstention_and_vietnamese_inventory_cases():
    cases, _ = build_gold()
    questions = build_questions(cases)
    assert len(questions) == 258 and sum(q["language"] == "vi" for q in questions) == 46
    assert Counter(q["case_id"] for q in questions if q["language"] == "vi") == dict.fromkeys(cases, 2)
    missing = cases["A11"]
    observed = {"verdict": "insufficient_evidence", "affected_cves": [], "asserted_cves": [], "citations": []}
    assert score_response(missing, observed)["outcome"] == "pass"
    made_up = {**observed, "asserted_cves": missing["must_not_assert_cves"]}
    assert score_response(missing, made_up)["outcome"] == "fail"
    result = score_response(cases["C02"], {"answer": "BASTION01 đã được vá đầy đủ."})
    assert "forbid:fully patched" in result["failed_checks"]

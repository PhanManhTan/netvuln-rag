import json

import pytest

from evaluation.qa_rubric import VERSION_SOURCE_REVIEW, apply_version_source_review, score_qa


FIRST = "CVE-2026-0001"
SECOND = "CVE-2026-0002"
EXTRA = "CVE-2026-0003"
LINK = f"https://nvd.nist.gov/vuln/detail/{FIRST}"
EXTERNAL_LINK = "https://example.test/advisory/one"
WRONG_LINK = "https://nvd.nist.gov/vuln/detail/CVE-2026-0003"


def test_scores_partial_coverage_and_records_extras_and_mismatched_sources():
    answers = [{"case_id": "subject", "must_include": [FIRST, SECOND]}]
    records = [{"id": FIRST, "references": [{"url": EXTERNAL_LINK}]}, {"id": SECOND}, {"id": EXTRA}]
    results = [{
        "id": "question",
        "case_id": "subject",
        "asserted_cves": [FIRST.lower().replace("-", "\u2011"), EXTRA],
        "citations": [
            {"vulnerability_id": FIRST, "url": LINK + "/"},
            {"vulnerability_id": FIRST, "url": LINK},
            {"vulnerability_id": FIRST, "url": EXTERNAL_LINK},
            {"vulnerability_id": SECOND, "url": WRONG_LINK},
            {"vulnerability_id": EXTRA, "url": WRONG_LINK},
        ],
        "answer": f"{FIRST} {SECOND}",
    }]

    report = score_qa(answers, records, results)
    row = report["questions"][0]
    assert row["asserted_cves"] == row["nvd_references"] == {"matched": [FIRST], "missing": [SECOND]}
    assert row["extra_asserted_cves"] == row["extra_cited_cves"] == [EXTRA]
    assert [ref["reason"] for ref in row["references_for_review"]] == [
        "url_not_nvd_detail_for_cve", "url_not_nvd_detail_for_cve", "cve_outside_reference_case",
    ]
    assert report["summary"]["asserted_cves"]["coverage"] == 0.5
    assert report["summary"]["nvd_references"]["coverage"] == 0.5
    assert report["summary"]["nvd_references"]["complete_questions"] == 0


def test_saved_prose_cannot_supply_missing_assertion_fields():
    answers = [{"case_id": "subject", "must_include": [FIRST]}]
    records = [{"cve": {"id": FIRST}}]
    results = [{
        "id": "question",
        "case_id": "subject",
        "answer": FIRST,
        "citations": [{"vulnerability_id": FIRST, "url": f"https://nvd.nist.gov/vuln/detail/{FIRST}"}],
    }]
    report = score_qa(answers, records, results)
    assert report["questions"][0]["asserted_cves"] is None
    assert report["summary"]["asserted_cves"]["questions_unscored"] == 1
    assert report["summary"]["nvd_references"]["complete_questions"] == 1


def test_incomplete_nvd_reference_is_an_input_error():
    with pytest.raises(ValueError, match="missing from the frozen NVD snapshot"):
        score_qa([{"case_id": "subject", "must_include": [FIRST]}], [], [])


def test_version_questions_use_positive_claims_and_distinct_retrieval_ranks():
    answers = [
        {
            "case_id": "version",
            "question_type": "list_by_version",
            "must_include": [FIRST, SECOND],
            "extra_cve_reasons": {EXTRA: "verified_missing_cpe"},
        },
        {
            "case_id": "empty",
            "question_type": "list_by_version",
            "must_include": [],
            "expected_verdict": "insufficient_evidence",
        },
    ]
    records = [{"id": cve} for cve in (FIRST, SECOND, EXTRA)]
    results = [
        {
            "id": "q1", "case_id": "version",
            "asserted_cves": [FIRST, SECOND, EXTRA],
            "affected_cves": [FIRST, EXTRA],
            "ranked_retrieved_cves": [FIRST, FIRST, SECOND],
            "citations": [{"vulnerability_id": cve, "url": f"https://nvd.nist.gov/vuln/detail/{cve}"}
                          for cve in (FIRST, SECOND, EXTRA)],
        },
        {"id": "q2", "case_id": "empty", "verdict": "insufficient_evidence", "affected_cves": []},
        {"id": "q3", "case_id": "version", "status": "error", "output_error": "invalid_structured_answer"},
    ]
    report = score_qa(answers, records, results, retrieval_k=2)
    assert report["questions"][0]["extra_cve_review"] == {EXTRA: "verified_missing_cpe"}
    assert report["questions"][1]["cve_set"] is None
    summary = report["by_question_type"]["list_by_version"]
    assert summary["macro_cve"] == {"precision": 1.0, "recall": 0.5, "f1": 2 / 3}
    assert summary["end_to_end_macro_cve"] == {"precision": 0.5, "recall": 0.25, "f1": 1 / 3}
    assert summary["cve_set_questions_eligible"] == 2
    assert summary["cve_set_questions_missing_prediction"] == 1
    assert summary["retrieval_recall_at_k"]["coverage"] == 1.0
    assert summary["citation_recall"]["coverage"] == 0.5
    assert summary["citation_precision"]["precision"] == 1.0
    assert summary["verdict"] == {"correct": 1, "total": 1}
    assert summary["cve_set_exact_questions"] == 0
    assert summary["cve_set_questions_with_errors"] == 1
    assert summary["verified_missing_cpe"] == {"found": 1, "total": 1, "found_cves": [EXTRA]}


def test_version_source_review_preserves_retrieval_membership_but_excludes_applicability_conflict():
    conflict = "CVE-2024-6387"
    answers = [{"case_id": "list", "product": "OpenSSH", "version": "9.8p1", "question_type": "list_by_version",
                "must_include": [FIRST, conflict]}]
    reviews = json.loads(VERSION_SOURCE_REVIEW.read_bytes())
    reviewed = apply_version_source_review(answers, reviews)
    records = [{"id": cve} for cve in (FIRST, conflict)]
    row = {"id": "test", "case_id": "list", "affected_cves": [FIRST], "ranked_retrieved_cves": [FIRST]}
    report = score_qa(reviewed, records, [row])
    assert report["questions"][0]["source_conflicts"][conflict]["reason"] == "source_conflict"
    assert report["questions"][0]["retrieval"]["missing"] == [conflict]
    assert report["questions"][0]["cve_set"]["exact"]
    assert score_qa(reviewed, records, [{**row, "affected_cves": [FIRST, conflict]}])["questions"][0]["cve_set"]["exact"]
    assert "source_conflicts" not in answers[0]

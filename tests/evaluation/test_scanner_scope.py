from hashlib import sha256
import json
from pathlib import Path

import pytest

from evaluation.benchmarks import scanner_scope


def _cohort():
    cve = "CVE-2023-3341"
    return {
        "inventory_origin": "lab",
        "snapshot_at": "2026-12-18T00:00:00Z",
        "inventory": {"a": {"version": "1"}, "b": {"version": "2"}, "c": {"version": "unknown"}},
        "reviewed": [{"host": host, "cve": cve, "label": label} for host, label in
                     (("a", "affected"), ("b", "not_affected"), ("c", "unknown"))],
        "questions": [
            {"id": "fleet", "intent": "cve_network", "hosts": ["a", "b", "c"], "cve": cve},
            {"id": "one", "intent": "cve_device", "hosts": ["a"], "cve": cve},
        ],
    }


def test_scanner_and_llm_share_pair_projection_and_metrics(tmp_path):
    cohort = _cohort()
    cve = "CVE-2023-3341"

    def pair(host):
        return {"host": host, "cve": cve}

    digest = sha256(json.dumps(cohort["inventory"], sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    gold = {"asset_by_ip": {"192.0.2.1": "a", "192.0.2.2": "b", "192.0.2.3": "c"},
            "assessed": [pair("a"), pair("b")], "affected": [pair("a")], "inventory_sha256": digest,
            "snapshot_at": cohort["snapshot_at"], "feed_version": "fixture"}
    xml = tmp_path / "fixture.xml"
    hosts = "".join(f"<host><ip>{ip}</ip><end>2026-12-18T00:00:10Z</end></host>" for ip in gold["asset_by_ip"])
    detections = "".join(f'<result><host>{ip}</host><nvt><refs><ref type="cve" id="{cve}"/></refs></nvt></result>'
                         for ip in gold["asset_by_ip"])
    xml.write_text(f"<report><scan_run_status>Done</scan_run_status><scan_start>2026-12-18T00:00:00Z</scan_start>"
                   f"<scan_end>2026-12-18T00:00:10Z</scan_end>{hosts}<results>{detections}</results></report>", encoding="utf-8")
    from_scanner = scanner_scope._scanner_rows(cohort, xml, gold)
    from_llm = [
        {"id": "fleet", "status": "ok", "findings": [["a", cve], ["b", cve], ["c", cve]], "unknown": []},
        {"id": "one", "status": "ok", "findings": [["a", cve]], "unknown": []},
    ]
    expected = scanner_scope._score(cohort, from_llm)
    assert scanner_scope._score(cohort, from_scanner) == expected
    assert [expected["all"][key] for key in ("tp", "fp", "fn", "out_of_audited_pairs")] == [2, 1, 0, 1]
    assert expected["all"]["exact_detected_set"] == 1


def test_bad_or_unassessed_answers_do_not_create_matching_claims():
    cohort = _cohort()
    cohort["questions"].append({"id": "unknown", "intent": "insufficient", "hosts": ["c"], "cve": "CVE-2023-3341"})
    predictions = [
        {"id": "fleet", "status": "invalid_output", "findings": [], "unknown": []},
        {"id": "one", "status": "ok", "findings": [["a", "CVE-2023-3341"]], "unknown": []},
        {"id": "unknown", "status": "ok", "findings": [], "unknown": ["c"]},
    ]
    result = scanner_scope._score(cohort, predictions)
    assert result["all"]["fn"] == 1
    assert result["all"]["scored_questions"] == 2
    assert result["insufficient"]["reported_unknown"] == 1
    cohort["inventory_origin"] = "mock"
    with pytest.raises(ValueError, match="corresponding lab inventory"):
        scanner_scope._scanner_rows(cohort, Path("fixture.xml"), {})


def test_question_and_inventory_are_identical_between_llm_modes():
    cohort = _cohort()
    cohort["inventory"]["a"]["product"] = "BIND"
    cohort["evidence"] = {"CVE-2023-3341": {"product": "BIND", "text": "Published advisory excerpt"}}
    question = {**cohort["questions"][1], "question": "CVE-2023-3341 có ảnh hưởng đến a không?"}
    baseline = json.loads(scanner_scope._prompt(cohort, question, False))
    grounded = json.loads(scanner_scope._prompt(cohort, question, True))
    assert baseline["question"] == grounded["question"] == question["question"]
    assert baseline["inventory"] == grounded["inventory"] == [cohort["inventory"]["a"]]
    assert baseline["evidence"] == []
    assert grounded["evidence"] == [cohort["evidence"]["CVE-2023-3341"]]
    assert "reviewed" not in grounded

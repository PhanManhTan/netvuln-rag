import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from collector.models import DeviceSnapshot, canonical_snapshot_bytes
from evaluation.lab_dataset import ADVISORIES, build_answers, generate_questions


def snapshot_report(path, version):
    device = DeviceSnapshot.model_validate({
        "device_id": "WEB",
        "collected_at": "2026-11-17T02:00:00Z",
        "boot_id": "same-ec2",
        "management_ip": "10.10.10.10",
        "collection_status": "collected",
        "os": {"ID": "ubuntu"},
        "software": [{
            "product_id": "nginx",
            "component": "nginx",
            "version": version,
            "binary_sha256": "a" * 64,
            "running": True,
            "evidence": {"scope": "experiment_target", "deployment_role": "web_server"},
        }],
    })
    snapshot_id = hashlib.sha256(canonical_snapshot_bytes(device)).hexdigest()
    report = {
        "complete": True,
        "expected_devices": 1,
        "devices": [{"device_id": "WEB", "snapshot_id": snapshot_id, "status": "ready"}],
        "snapshots": [{"snapshot_id": snapshot_id, **device.model_dump(mode="json")}],
    }
    path.write_text(json.dumps({"collector_snapshot": report}), encoding="utf-8")
    return path


def test_answer_bank_uses_observed_versions_and_untampered_snapshots(tmp_path):
    before = snapshot_report(tmp_path / "before.json", "1.24.0")
    after = snapshot_report(tmp_path / "after.json", "1.26.2")
    cases = build_answers([before, after], ADVISORIES)
    assert [case["intent"] for case in cases] == ["cve_version", "cve_version"]
    assert [case["answer"]["verdict"] for case in cases] == ["affected", "not_affected"]
    assert all(case["answer"]["scope"] == "version" for case in cases)
    assert all(case["review_status"] == "draft" for case in cases)
    assert len({case["snapshot_id"] for case in cases}) == 2
    after.write_text(after.read_text().replace("1.26.2", "1.24.0"), encoding="utf-8")
    with pytest.raises(ValueError, match="Snapshot hash mismatch"):
        build_answers([after], ADVISORIES)


def test_llm_receives_only_question_hints_and_variants_keep_case_id(tmp_path):
    report = snapshot_report(tmp_path / "after.json", "1.26.2")
    case = next(case for case in build_answers([report], ADVISORIES) if case["intent"] == "cve_version")
    generate = Mock(return_value=json.dumps([
        "Does CVE-2024-7347 affect our web server?",
        "Is the nginx release we're running affected by CVE-2024-7347?",
    ]))
    questions = generate_questions([case], SimpleNamespace(generate=generate), "groq", 2)
    hints = json.loads(generate.call_args.args[1])
    assert "questions in English" in generate.call_args.args[0]
    assert set(hints) == {"intent", "context", "keywords", "cve", "count"}
    assert hints["context"]["device"] == "web server"
    assert hints["context"]["software"] == "nginx"
    assert hints["keywords"] == []
    assert "1.26.2" not in generate.call_args.args[1]
    assert len(questions) == 2 and all(row["case_id"] == case["case_id"] for row in questions)
    assert len({row["answer_case_sha256"] for row in questions}) == 1
    assert all("answer" not in row for row in questions)


def test_legacy_device_name_is_usable_with_english_questions(tmp_path):
    report = snapshot_report(tmp_path / "after.json", "1.26.2")
    case = build_answers([report], ADVISORIES)[0]
    case["context"] = {"device": "thiết bị WEB", "software": "nginx", "subject_names": ["thiết bị WEB"]}
    question = "Does CVE-2024-7347 affect the version running on device WEB?"
    generate = Mock(return_value=json.dumps([question]))
    rows = generate_questions([case], SimpleNamespace(generate=generate), None, 1)
    assert rows[0]["question"] == question
    assert json.loads(generate.call_args.args[1])["context"]["subject_names"] == ["device WEB"]


def test_older_inventory_and_role_cases_are_skipped():
    generate = Mock()
    cases = [{"intent": "inventory"}, {"intent": "software_role"}]
    assert generate_questions(cases, SimpleNamespace(generate=generate), None, 3) == []
    generate.assert_not_called()


@pytest.mark.parametrize("text", [
    "Does CVE-2024-7347 affect the web server running 1.26.2?",
    "Is our DNS server affected by CVE-2024-7347?",
    "Does CVE-2024-9999 apply to our web server?",
    "Is WEB affected by CVE-2024-7347?",
    "Can an attacker exploit CVE-2024-7347 on the web server?",
    "Is nginx on the web server exploitable with CVE-2024-7347?",
])
def test_llm_candidate_cannot_reveal_version_or_change_scope(tmp_path, text):
    report = snapshot_report(tmp_path / "after.json", "1.26.2")
    case = next(case for case in build_answers([report], ADVISORIES) if case["intent"] == "cve_version")
    with pytest.raises(ValueError, match="changed scope or revealed"):
        generate_questions([case], SimpleNamespace(generate=lambda *_args: json.dumps([text])), None, 1)

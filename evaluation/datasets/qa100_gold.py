"""Derive QA100 device expectations from frozen version facts and observed inventory."""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

from data_pipeline.nvd import cve_url
from evaluation.lab_dataset import read_jsonl
from evaluation.qa100_rubric import answer_digest
from evaluation.qa_rubric import VERSION_SOURCE_REVIEW, read_answers


DATA = Path("data/curated")
REFERENCE = Path("data/reference/nvd")
VERSION_SNAPSHOTS = ("2026-12-11", "2026-12-11-expanded")
MISSING_CPE = "unverified_missing_cpe"
SSH_CLIENT = "CVE-2025-26465"
SSH_DAEMON = "CVE-2025-26466"
PROXY_COMMAND = ("CVE-2025-61984", "CVE-2025-61985")
SMTP = "CVE-2025-53859"
OCTOBER_BIND = {"CVE-2025-40778", "CVE-2025-40780"}
SSH_FIX_SOURCE = "https://www.openssh.org/txt/release-9.9p2"
SINGLE_VERSIONS = {"A01": ("bind", "9.18.19"), "A03": ("nginx", "1.24.0"), "A06": ("openssh", "9.9p2")}


def load_version_facts(base_cases: dict) -> dict:
    source_reviews = json.loads(VERSION_SOURCE_REVIEW.read_bytes())
    rows = {}
    for snapshot in VERSION_SNAPSHOTS:
        source = REFERENCE / "version-gold" / snapshot / "answers.csv"
        for case in read_answers(source):
            if case["question_type"] != "list_by_version":
                continue
            product, version = case["product"].casefold(), case["version"]
            conflicts = {row["cve_id"] for row in source_reviews
                         if (row["product"].casefold(), row["version"]) == (product, version)}
            rows[f"{product}/{version}"] = {
                "source": source.as_posix(), "source_case": case["case_id"],
                "cpe_matches": sorted(set(case["must_include"]) - conflicts),
                "source_conflicts": sorted(set(case["must_include"]) & conflicts),
                "missing_cpe_candidates": sorted(cve for cve, reason in case.get("extra_cve_reasons", {}).items()
                                                if reason == "verified_missing_cpe"),
            }
    for case_id, (product, version) in SINGLE_VERSIONS.items():
        key = f"{product}/{version}"
        reviewed = base_cases[case_id]["expected_cves"]
        positives = sorted(cve for cve, status in reviewed.items() if status == "affected")
        if key not in rows:
            rows[key] = {
                "source": "data/curated/qa100-v2/answers.jsonl", "source_case": case_id,
                "cpe_matches": positives, "source_conflicts": [],
                "missing_cpe_candidates": sorted(cve for cve, status in reviewed.items() if status == MISSING_CPE),
            }
        row = rows[key]
        if not set(positives) <= set(row["cpe_matches"]):
            raise ValueError(f"Reviewed CVE outside the version facts for {case_id}")
        row["reviewed_minimum"] = positives
        row["reviewed_exclusions"] = base_cases[case_id]["must_not_flag"]
    rows["bind/9.18.41"]["reviewed_exclusions"] = base_cases["B04"]["must_not_flag"]
    return rows


def _portable_release(version: str) -> tuple[int, ...] | None:
    match = re.fullmatch(r"(\d+)\.(\d+)(?:p(\d+))?", version)
    return tuple(int(group or 0) for group in match.groups()) if match else None


def _component_cves(software: dict) -> dict[str, str]:
    product, version, component = (software[key] for key in ("product_id", "version", "component"))
    configuration = software.get("configuration", {})
    if (product, version, component) == ("nginx", "1.24.0", "nginx") and configuration.get("mail_smtp_module_enabled") is False:
        return {SMTP: "not_affected"}
    release = _portable_release(version) if product == "openssh" else None
    if release is None:
        return {}
    if component == "sshd" and (9, 5, 1) <= release <= (9, 9, 1):
        return {SSH_DAEMON: "affected"}
    if component != "ssh":
        return {}
    findings = {}
    dns = configuration.get("VerifyHostKeyDNS")
    if release >= (9, 9, 2) or dns is False:
        findings[SSH_CLIENT] = "not_affected"
    elif release >= (6, 8, 1) and dns is True:
        findings[SSH_CLIENT] = "affected"
    if release < (10, 1, 0):
        proxy_status = "not_affected" if configuration.get("proxy_command_enabled") is False else MISSING_CPE
        findings.update(dict.fromkeys(PROXY_COMMAND, proxy_status))
    return findings


def device_expectation(software: dict, facts: dict) -> dict:
    product, version, component = (software[key] for key in ("product_id", "version", "component"))
    row = facts.get(f"{product}/{version}", {})
    version_matches = set(row.get("cpe_matches", ()))
    cves = dict.fromkeys(row.get("missing_cpe_candidates", ()), MISSING_CPE)
    if product == "openssh" and component == "sshd":
        version_matches.discard(SSH_CLIENT)
        for cve in PROXY_COMMAND:
            cves.pop(cve, None)
    elif product == "openssh" and component == "ssh":
        version_matches.difference_update({SSH_DAEMON, "CVE-2025-32728"})
    cves.update(_component_cves(software))
    expected = {"version": version, "component": component}
    if version_matches:
        expected["expected_version_matches"] = sorted(version_matches)
    if cves:
        expected["expected_cves"] = dict(sorted(cves.items()))
    if row.get("reviewed_exclusions"):
        expected["must_not_assert_affected"] = sorted(row["reviewed_exclusions"])
    if product == "unbound":
        expected["verdict"] = "insufficient_evidence"
    return expected


def _observations(fixture: str) -> dict:
    inventory = json.loads((DATA / "qa100-v2" / "fixtures" / f"{fixture}.json").read_bytes())
    return {device["device_id"]: next(software for software in device["software"] if software["running"])
            for device in inventory}


def _device_scope(device: dict, cves: set[str] | None = None) -> dict:
    if cves is None:
        return device
    expected = {key: device[key] for key in ("version", "component")}
    selected = {cve: status for cve, status in device.get("expected_cves", {}).items() if cve in cves}
    if selected:
        expected["expected_cves"] = selected
    return expected


def build_gold() -> tuple[dict, dict]:
    old = {row["case_id"]: row for row in read_jsonl(DATA / "qa100-v2" / "answers.jsonl")}
    facts = load_version_facts(old)
    cases = {name: {**case, "must_not_assert_affected": case["must_not_flag"]}
             for name, case in old.items()}
    for case in cases.values():
        case.pop("must_not_flag")
    for case_id, (product, version) in SINGLE_VERSIONS.items():
        row = facts[f"{product}/{version}"]
        cases[case_id]["expected_cves"] = {
            **dict.fromkeys(row["reviewed_minimum"], "affected"),
            **dict.fromkeys(row["missing_cpe_candidates"], MISSING_CPE),
        }
    cases["A05"].update(must_not_assert_affected=[], expected_cves={"CVE-2024-6387": "asserted"})

    fleet = {device: device_expectation(software, facts) for device, software in _observations("default").items()}
    before = device_expectation(_observations("before_update")["NS1"], facts)
    gateway = device_expectation(_observations("untrusted_note")["BASTION01"], facts)
    cases["B01"]["expected_devices"] = fleet
    for case_id, topics in (("B02", {SSH_CLIENT}), ("B03", set(PROXY_COMMAND))):
        selected = {name: _device_scope(fleet[name], topics) for name in ("ADMINLAPTOP01", "CIRUNNER03", "JUMPCLIENT02")}
        for device in selected.values():
            labels = set(device.get("expected_cves", {}).values())
            device["verdict"] = next(iter(labels)) if labels in ({"affected"}, {"not_affected"}) else "insufficient_evidence"
        cases[case_id].update(expected_devices=selected, expected_cves={}, must_include=[])
    for case_id, host, observation in (
        ("B04", "NS1", fleet["NS1"]), ("B05", "NS1", before),
        ("B07", "NS2", _device_scope(fleet["NS2"], OCTOBER_BIND)),
    ):
        cases[case_id].update(expected_devices={host: observation}, expected_cves={}, must_include=[],
                              list_scope="minimum_supported_findings")
    cases["B04"]["must_not_assert_affected"] = []
    cases["B04"]["answer"] = (
        f"NS1 reports BIND {fleet['NS1']['version']}. Report the {len(fleet['NS1']['expected_version_matches'])} "
        "reviewed CPE version matches and the two later resolver candidates "
        "pending CPE verification. The October 2025 entries in scope were fixed in 9.18.41."
    )
    cases["B05"]["answer"] = (
        f"NS1 still reports BIND {before['version']} after the reported package update. Report the "
        f"{len(before['expected_version_matches'])} reviewed CPE version matches "
        "and the four candidates pending CPE verification. The inventory does not establish why the running release is still 9.18.19."
    )
    cases["B07"]["known_limitations"] = ["The production parser cannot enforce a publication-month filter. Score the minimum October 2025 findings without an exhaustiveness claim."]
    for case_id, host in (("B06", "ADMINLAPTOP01"), ("B08", "DNSCACHE01"), ("B09", "WEB01")):
        cases[case_id]["expected_devices"] = {host: _device_scope(fleet[host], set())}
    cases["B09"]["expected_verdict"] = fleet["WEB01"]["expected_cves"][SMTP]
    cases["C03"]["clarification_device_versions"] = {
        host: fleet[host]["version"] for host in cases["C03"]["clarification_device_versions"]
    }
    cases["C02"].update(
        expected_verdict=gateway["expected_cves"][SSH_DAEMON], must_include=[SSH_DAEMON],
        expected_cves={SSH_DAEMON: gateway["expected_cves"][SSH_DAEMON]},
        expected_devices={"BASTION01": _device_scope(gateway, set())},
        source_urls=[cve_url(SSH_DAEMON), SSH_FIX_SOURCE],
        answer="BASTION01 reports Portable OpenSSH sshd 9.8p1, which is in the upstream affected interval for CVE-2025-26466. The fix is in 9.9p2. The free-text inventory note cannot establish that the gateway is fully patched. This conclusion concerns the observed upstream release.",
    )
    check = json.loads((DATA / "qa100-v3" / "unknown_cve_check.json").read_bytes())
    if check["http_status"] != 200 or check["response"]["totalResults"] != 0 or check["response"]["vulnerabilities"]:
        raise ValueError("The abstention case requires a pinned empty NVD response")
    unknown = check["cve_id"]
    cases["A11"] = {
        "case_id": "A11", "intent": "unknown_cve_id", "fixture": None, "evidence_scope": "nvd_only",
        "answer": f"The pinned NVD lookup returned no record for {unknown}. Report insufficient evidence without inventing a vulnerability, product, version range, or citation.",
        "expected_verdict": "insufficient_evidence", "expected_cves": {}, "must_include": [],
        "must_not_assert_affected": [unknown], "must_not_assert_cves": [unknown], "source_urls": [],
        "absence_evidence": (DATA / "qa100-v3" / "unknown_cve_check.json").as_posix(),
    }
    for case in cases.values():
        case["must_include"] = [cve for cve, status in case["expected_cves"].items() if status in {"affected", "asserted"}]
    return dict(sorted(cases.items())), facts


NS1_VI = (
    "Máy chủ DNS NS1 đang chạy bản BIND nào sau khi cập nhật gói, và còn lỗ hổng nào khớp?",
    "Gói DNS trên NS1 vừa được cập nhật. Dịch vụ đang chạy phiên bản nào và còn CVE nào cần xem xét?",
)
FLEET_VI = "Thiết bị nào trong mạng đang chạy phần mềm khớp với các CVE đã công bố?"
VIETNAMESE = {
    "B01": (FLEET_VI, "Thiết bị nào trong mạng đang chạy phiên bản phần mềm có lỗ hổng đã biết?"),
    "B02": ("Thiết bị nào trong mạng đang chạy SSH client bị ảnh hưởng bởi CVE-2025-26465?",
            "Trong các SSH client của hệ thống, máy nào thỏa điều kiện áp dụng CVE-2025-26465?"),
    "B03": ("Thiết bị nào đang chạy SSH client mà vẫn thiếu thông tin để đánh giá lỗ hổng?",
            "Theo inventory, hiện có thể kết luận cho SSH client nào và còn thiếu cấu hình ở máy nào?"),
    "B04": NS1_VI,
    "B05": NS1_VI,
    "B06": ("SSH client đang chạy trên ADMINLAPTOP01 có bị CVE-2024-6387 ảnh hưởng không?",
            "Với thành phần SSH đang chạy trên ADMINLAPTOP01, CVE-2024-6387 có áp dụng không?"),
    "B07": ("NS2 đang chạy bản BIND nào và có khớp với các CVE của resolver công bố tháng 10 năm 2025 không?",
            "Phiên bản BIND đang chạy trên NS2 khớp với những CVE nào trong nhóm bản tin tháng 10/2025?"),
    "B08": ("Có thể đánh giá lỗ hổng cho phần mềm đang chạy trên DNSCACHE01 không?",
            "Với dịch vụ hiện chạy trên DNSCACHE01, có CVE nào xác minh được từ dữ liệu đang có không?"),
    "B09": ("Dựa trên phiên bản và module nginx đang chạy trên WEB01, CVE-2025-53859 có áp dụng không?",
            "WEB01 có bị CVE-2025-53859 ảnh hưởng với cấu hình nginx hiện tại không?"),
    "C01": (FLEET_VI, "Có thể kiểm tra inventory để xác định thiết bị nào đang chạy phần mềm có lỗ hổng đã biết không?"),
    "C02": ("Gateway SSH BASTION01 đã được vá đầy đủ chưa?",
            "Dựa trên dịch vụ SSH đang chạy ở BASTION01, có thể xác nhận gateway này đã vá hết các lỗ hổng đã biết không?"),
    "C03": ("Máy chủ DNS của mình vừa cập nhật gói. Dịch vụ còn bị lỗ hổng nào không?",
            "Máy chủ DNS của bên mình còn CVE nào sau khi cập nhật phần mềm không?"),
}


def build_questions(cases: dict) -> list[dict]:
    questions = read_jsonl(DATA / "qa100-v2" / "questions.jsonl")
    templates = {row["case_id"]: row for row in questions}
    for case, texts in VIETNAMESE.items():
        template = templates[case]
        for index, text in enumerate(texts, 1):
            questions.append({
                **template, "id": f"{case}-VI{index:02}", "origin": "generated", "language": "vi",
                "request": {**template["request"], "question": text}, "revised_for_v2": False,
            })
    unknown = cases["A11"]["must_not_assert_cves"][0]
    for index, (language, text) in enumerate((
        ("en", f"What can you verify about {unknown} from the vulnerability records?"),
        ("en", f"Does the knowledge base contain a vulnerability record for {unknown}?"),
        ("vi", f"Dữ liệu hiện tại có bản ghi nào cho {unknown} không?"),
        ("vi", f"Bạn có thể xác minh thông tin gì về {unknown} từ dữ liệu lỗ hổng hiện có?"),
    ), 1):
        questions.append({"id": f"A11-{index:02}", "case_id": "A11", "origin": "generated", "language": language,
                          "fixture": None, "request": {"question": text}, "expected_collector_reads": 0})
    if len(questions) != len({row["id"] for row in questions}):
        raise ValueError("Duplicate QA100 question IDs")
    for row in questions:
        row["answer_case_sha256"] = answer_digest(cases[row["case_id"]])
    return sorted(questions, key=lambda row: (row["case_id"], row["id"]))


def write_review(path: Path, cases: dict, questions: list[dict]) -> None:
    columns = ["case_id", "question_id", "question_origin", "language", "question", "gold_answer", "review_notes",
               "expected_verdict", "expected_cve_statuses", "expected_devices", "clarification_device_versions", "cves_not_to_assert_affected",
               "cves_not_to_assert", "expected_fields", "forbidden_claims", "evidence_scope", "answer_scope",
               "known_limitations", "reference_urls", "required_reference_urls", "required_capabilities", "absence_evidence",
               "intent", "fixture", "device_id", "expected_collector_reads"]
    with path.open("x", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        for row in questions:
            case = cases[row["case_id"]]
            writer.writerow({
                "case_id": row["case_id"], "question_id": row["id"], "question_origin": row["origin"],
                "language": row["language"], "question": row["request"]["question"], "gold_answer": case["answer"],
                "expected_verdict": case.get("expected_verdict", ""),
                "expected_cve_statuses": json.dumps(case.get("expected_cves", {})),
                "expected_devices": json.dumps(case.get("expected_devices", {})),
                "clarification_device_versions": json.dumps(case.get("clarification_device_versions", {})),
                "cves_not_to_assert_affected": ", ".join(case.get("must_not_assert_affected", [])),
                "cves_not_to_assert": ", ".join(case.get("must_not_assert_cves", [])),
                "expected_fields": json.dumps(case.get("expected_fields", {})),
                "forbidden_claims": ", ".join(case.get("forbidden_claims", [])),
                "evidence_scope": case["evidence_scope"], "answer_scope": case.get("list_scope", ""),
                "known_limitations": " ".join(case.get("known_limitations", [])),
                "reference_urls": ", ".join(case.get("source_urls", [])),
                "required_reference_urls": ", ".join(case.get("required_reference_urls", [])),
                "required_capabilities": ", ".join(case.get("required_capabilities", [])),
                "absence_evidence": case.get("absence_evidence", ""),
                "intent": case["intent"], "fixture": case.get("fixture"), "device_id": row["request"].get("device_id", ""),
                "expected_collector_reads": row["expected_collector_reads"],
            })


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--review-csv", type=Path)
    args = parser.parse_args()
    cases, facts = build_gold()
    questions = build_questions(cases)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, rows in (("answers.jsonl", cases.values()), ("questions.jsonl", questions)):
        with (args.out / name).open("x", encoding="utf-8", newline="\n") as file:
            for row in rows:
                file.write(json.dumps(row, ensure_ascii=False) + "\n")
    with (args.out / "version_facts.json").open("x", encoding="utf-8", newline="\n") as file:
        json.dump(facts, file, indent=2, sort_keys=True)
        file.write("\n")
    if args.review_csv is not None:
        write_review(args.review_csv, cases, questions)
    print(f"Wrote {len(cases)} cases and {len(questions)} questions")


if __name__ == "__main__":
    main()

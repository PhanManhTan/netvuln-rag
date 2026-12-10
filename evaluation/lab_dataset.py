"""Build lab answers from frozen observations, then ask an LLM for question drafts."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from typing import Literal

from pydantic import BaseModel, Field, HttpUrl

from collector.models import DeviceSnapshot, canonical_snapshot_bytes
from rag.generation.client import LLMClient
from rag.identifiers import find_cve_ids


ADVISORIES = Path(__file__).with_name("lab_advisories.jsonl")
EXPECTED_VERSIONS = re.compile(r"(?<!\w)\d+(?:\.\d+)+(?:p\d+)?(?!\w)")
EXPLOIT_QUESTION = re.compile(r"khai thác|tấn công|(?<!\w)(?:exploit\w*|attack\w*|compromis\w*)(?!\w)", re.IGNORECASE)
DEVICE_NAMES = {
    "router": ("router", "bộ định tuyến"),
    "switch": ("switch", "thiết bị chuyển mạch", "bộ chuyển mạch"),
    "web_server": ("web server", "máy chủ web"),
    "dns_server": ("DNS server", "máy chủ DNS", "máy phân giải DNS"),
    "vpn_server": ("VPN server", "máy chủ VPN"),
    "client": ("client", "máy khách", "máy trạm", "máy client"),
}
SOFTWARE_NAMES = {
    "apache": ("Apache HTTP Server", "Apache"),
    "bind": ("BIND 9", "BIND"),
    "frr": ("FRRouting", "FRR"),
    "haproxy": ("HAProxy",),
    "nginx": ("nginx",),
    "openvpn": ("OpenVPN",),
    "openssh": ("OpenSSH Portable", "OpenSSH"),
}
QUESTION_PROMPT = """Viết câu hỏi ngắn bằng tiếng Việt như người quản trị hỏi trợ lý về mạng của mình.
Trả về đúng số lượng yêu cầu dưới dạng mảng JSON các chuỗi.
Mỗi câu hỏi xem phần mềm hiện dùng trên thiết bị có bị CVE đã cho ảnh hưởng không.
Giữ đúng mã CVE. Dùng tên thiết bị đầy đủ như web server, DNS server, router,
hoặc tên phần mềm để người đọc biết ngay đang hỏi về đâu.
Các từ khóa chỉ bổ sung ngữ cảnh. Diễn đạt thoải mái, dùng thuật ngữ tiếng Anh
khi tự nhiên và giữ nguyên tên sản phẩm. Câu hỏi có thể nhắc thiết bị, phần mềm,
hoặc cả hai. Mỗi biến thể là một câu hỏi độc lập và giữ cùng đối tượng, cùng CVE.
Ưu tiên câu trực tiếp, tránh văn phong báo cáo như "xác nhận liệu", "thuộc danh sách
vulnerable" hoặc lặp lại "phạm vi ảnh hưởng theo advisory".
Đáp án chuẩn xác định phiên bản phần mềm có liên quan đến CVE. Câu hỏi chỉ hỏi
về lỗ hổng đó. Không hỏi chức năng, đề xuất nâng cấp, đã bị tấn công hay có thể
khai thác thành công không; đây là các nhiệm vụ khác với kiểm tra version.
Không nêu số phiên bản, đáp án hoặc ngụ ý đã vá/chưa vá. Trích dẫn được hệ thống
trả lời cung cấp mặc định, không thêm yêu cầu dẫn nguồn vào mỗi câu hỏi.
Đừng biến mọi câu thành một khuôn chỉ đổi vài từ. Đọc lại từng câu xem có giống
người vận hành thật sự hỏi trong hội thoại không."""


class AdvisoryRule(BaseModel):
    product_id: str
    cve: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    version_verdicts: dict[str, Literal["affected", "not_affected"]] = Field(min_length=1)
    source_url: HttpUrl
    source_summary: str = Field(min_length=1)
    conditions: str = Field(min_length=1)
    keywords: tuple[str, ...] = ()


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def write_jsonl(path: Path, rows: list[dict]) -> None:
    if not rows:
        raise ValueError("No cases to write")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        for row in rows:
            output.write(json.dumps(row, ensure_ascii=False) + "\n")


def build_answers(snapshot_paths: list[Path], rules_path: Path) -> list[dict]:
    rules_bytes = rules_path.read_bytes()
    rules_hash = hashlib.sha256(rules_bytes).hexdigest()
    rules_by_product: dict[str, list[AdvisoryRule]] = {}
    rule_keys = set()
    for line in rules_bytes.decode("utf-8").splitlines():
        if not line.strip():
            continue
        rule = AdvisoryRule.model_validate_json(line)
        key = (rule.product_id, rule.cve)
        if key in rule_keys:
            raise ValueError(f"Duplicate advisory rule: {key}")
        rule_keys.add(key)
        rules_by_product.setdefault(rule.product_id, []).append(rule)
    if not rules_by_product:
        raise ValueError("At least one advisory rule is required")

    cases = []
    seen_runs = set()
    for path in snapshot_paths:
        raw_report = path.read_bytes()
        report_hash = hashlib.sha256(raw_report).hexdigest()
        if report_hash in seen_runs:
            raise ValueError(f"Duplicate snapshot input: {path}")
        seen_runs.add(report_hash)
        report = json.loads(raw_report)
        frozen = report.get("collector_snapshot", report)
        snapshots = frozen.get("snapshots", [])
        ready = {row["device_id"]: row["snapshot_id"] for row in frozen.get("devices", []) if row["status"] == "ready"}
        if not (
            frozen.get("complete") is True
            and snapshots
            and len(snapshots) == len(ready) == frozen.get("expected_devices")
            and {row["device_id"] for row in snapshots} == ready.keys()
        ):
            raise ValueError(f"Expected a complete frozen collector snapshot: {path}")

        observed_devices = []
        for row in sorted(snapshots, key=lambda item: item["device_id"]):
            device = DeviceSnapshot.model_validate({key: value for key, value in row.items() if key != "snapshot_id"})
            identity = hashlib.sha256(canonical_snapshot_bytes(device)).hexdigest()
            if row.get("snapshot_id") != identity or ready[device.device_id] != identity:
                raise ValueError(f"Snapshot hash mismatch for {device.device_id}: {path}")
            targets = [item for item in device.software if item.evidence.get("scope") == "experiment_target"]
            if device.collection_status != "collected" or device.errors or len(targets) != 1:
                raise ValueError(f"Missing observed experiment software for {device.device_id}")
            software = targets[0]
            if not software.version or not software.binary_sha256 or software.error or software.running is not True:
                raise ValueError(f"Missing running binary evidence for {device.device_id}")
            role = software.evidence.get("deployment_role")
            observed_devices.append((device.device_id, identity, software, role if isinstance(role, str) else None))

        role_counts = Counter(role for _, _, _, role in observed_devices)
        product_counts = Counter(software.product_id for _, _, software, _ in observed_devices)
        for device_id, identity, software, role in observed_devices:
            device_names = DEVICE_NAMES.get(role, ())
            software_names = SOFTWARE_NAMES.get(software.product_id, (software.product_id,))
            if device_names and role_counts[role] > 1:
                device_names = tuple(f"{name} {device_id}" for name in device_names)
            aliases = device_names + (software_names if product_counts[software.product_id] == 1 else ())
            if not aliases:
                aliases = (f"thiết bị {device_id}",)
            base = {
                "device_id": device_id,
                "snapshot_id": identity,
                "snapshot_report_sha256": report_hash,
                "review_status": "draft",
            }
            observed = {
                "product_id": software.product_id,
                "component": software.component,
                "version": software.version,
                "running": software.running,
            }
            case_prefix = f"{report_hash}-{device_id}"
            for rule in rules_by_product.get(software.product_id, []):
                verdict = rule.version_verdicts.get(software.version)
                if verdict is None:
                    continue
                cases.append({
                    **base,
                    "case_id": f"{case_prefix}-{rule.cve.lower()}",
                    "intent": "cve_version",
                    "cve": rule.cve,
                    "context": {
                        "device": device_names[0] if device_names else aliases[0],
                        "software": software_names[0],
                        "subject_names": list(aliases),
                    },
                    "keywords": list(rule.keywords),
                    "advisories_sha256": rules_hash,
                    "answer": {
                        **observed,
                        "verdict": verdict,
                        "scope": "version",
                        "source_url": str(rule.source_url),
                        "source_summary": rule.source_summary,
                        "conditions": rule.conditions,
                    },
                })
    return cases


def generate_questions(
    cases: list[dict], llm: LLMClient, provider: str | None, variants: int,
) -> list[dict]:
    cases = [case for case in cases if case.get("intent") == "cve_version"]
    rows = []
    seen_cases = set()
    for case in cases:
        case_id = case["case_id"]
        if case_id in seen_cases:
            raise ValueError(f"Duplicate answer case: {case_id}")
        seen_cases.add(case_id)
        case_bytes = json.dumps(case, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        case_hash = hashlib.sha256(case_bytes).hexdigest()
        if not case.get("context", {}).get("subject_names"):
            raise ValueError(f"Missing device context for {case_id}; rebuild the answer bank")
        hints = {key: case[key] for key in ("intent", "context", "keywords", "cve")}
        raw = llm.generate(QUESTION_PROMPT, json.dumps({**hints, "count": variants}, ensure_ascii=False), provider).strip()
        fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", raw, re.DOTALL | re.IGNORECASE)
        candidates = json.loads(fenced.group(1) if fenced else raw)
        if not isinstance(candidates, list) or len(candidates) != variants:
            raise ValueError(f"Expected {variants} question variants for {case_id}")
        normalized = set()
        expected_cves = {case["cve"]}
        subject_names = "|".join(re.escape(name) for name in case["context"]["subject_names"])
        subject_pattern = re.compile(rf"(?<!\w)(?:{subject_names})(?!\w)", re.IGNORECASE)
        for index, candidate in enumerate(candidates, 1):
            if not isinstance(candidate, str):
                raise ValueError(f"Expected a text question for {case_id}")
            question = " ".join(candidate.split())
            if (
                "?" not in question or len(question) > 500
                or not subject_pattern.search(question)
                or set(find_cve_ids(question)) != expected_cves
                or EXPECTED_VERSIONS.search(question)
                or EXPLOIT_QUESTION.search(question)
            ):
                raise ValueError(f"Question changed scope or revealed answer information for {case_id}")
            key = " ".join(re.findall(r"\w+", question.casefold()))
            if key in normalized:
                raise ValueError(f"Repeated question variant for {case_id}")
            normalized.add(key)
            rows.append({
                "id": f"{case_id}-{index}",
                "case_id": case_id,
                "answer_case_sha256": case_hash,
                "question": question,
                "review_status": "draft",
            })
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    answers = commands.add_parser("answers")
    answers.add_argument("--snapshot", type=Path, action="append", required=True)
    answers.add_argument("--advisories", type=Path, default=ADVISORIES)
    answers.add_argument("--output", type=Path, required=True)
    questions = commands.add_parser("questions")
    questions.add_argument("--answers", type=Path, required=True)
    questions.add_argument("--provider", choices=LLMClient.supported_providers)
    questions.add_argument("--variants", type=int, choices=range(1, 6), default=3)
    questions.add_argument("--limit", type=int, help="Only use the first N answer cases")
    questions.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.output.exists():
            raise ValueError(f"Output already exists: {args.output}")
        if args.command == "answers":
            rows = build_answers(args.snapshot, args.advisories)
        else:
            if args.limit is not None and args.limit < 1:
                raise ValueError("--limit must be positive")
            cases = [case for case in read_jsonl(args.answers) if case.get("intent") == "cve_version"][:args.limit]
            rows = generate_questions(cases, LLMClient(), args.provider, args.variants)
        write_jsonl(args.output, rows)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print(f"Wrote {len(rows)} draft rows to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Score device/CVE findings from an existing Greenbone XML export."""

import argparse
import json
import re
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree


_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _pairs(rows):
    pairs = set()
    for item in rows:
        host, cve = item["host"], item["cve"].upper()
        if not isinstance(host, str) or not host or not _CVE.fullmatch(cve):
            raise ValueError(f"Invalid asset/CVE tuple: {item!r}")
        pairs.add((host, cve))
    return pairs


def _metrics(detections, assessed, affected):
    predicted = detections & assessed
    tp = predicted & affected
    fp = predicted - affected
    fn = affected - predicted

    def serialize(items):
        return [{"host": host, "cve": cve} for host, cve in sorted(items)]

    return {
        "assessed_pairs": len(assessed),
        "tp": len(tp),
        "fp": len(fp),
        "fn": len(fn),
        "precision": len(tp) / len(predicted) if predicted else None,
        "recall": len(tp) / len(affected) if affected else None,
        "f1": 2 * len(tp) / (len(predicted) + len(affected)) if predicted or affected else None,
        "false_positives": serialize(fp),
        "false_negatives": serialize(fn),
        "outside_assessed_pairs": serialize(detections - assessed),
    }


def read_greenbone_detections(xml: bytes, hosts: dict[str, str], required_hosts: set[str]) -> tuple[set[tuple[str, str]], dict]:
    """Read completed observations from a supplied Greenbone XML export."""
    if not hosts or len(hosts.values()) != len(set(hosts.values())):
        raise ValueError("Provide a one-to-one mapping from Greenbone scan IPs to audited asset IDs")
    if required_hosts - set(hosts.values()):
        raise ValueError("All requested devices must map to Greenbone targets")
    try:
        report = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid Greenbone XML report") from exc
    for element in report.iter():
        element.tag = element.tag.rsplit("}", 1)[-1]
    reports = [node for node in report.iter("report") if node.find("./results") is not None]
    if len(reports) != 1 or reports[0].findtext("scan_run_status") != "Done":
        raise ValueError("Provide a completed Greenbone XML report with its complete results")
    report = reports[0]
    scan_start, scan_end = report.findtext("scan_start"), report.findtext("scan_end")
    if not scan_start or not scan_end:
        raise ValueError("The report must include the completed scan's start and end timestamps")
    start_at, end_at = datetime.fromisoformat(scan_start), datetime.fromisoformat(scan_end)
    if not start_at.tzinfo or not end_at.tzinfo or end_at < start_at:
        raise ValueError("The scan timestamps must be ordered and timezone-aware")

    ips_audited = {ip for ip, host in hosts.items() if host in required_hosts}
    ips_completed = {row.findtext("ip", "").strip() for row in report.findall("./host") if row.findtext("end")}
    if not ips_audited <= ips_completed:
        raise ValueError("The report does not confirm host completion for all audited targets")

    results = report.findall("./results/result")
    full_count = report.findtext("./result_count/full")
    if full_count is not None and len(results) != int(full_count):
        raise ValueError("Upload the unfiltered, unpaginated Greenbone XML report")

    detections = set()
    for result in results:
        ip = (result.findtext("host") or "").strip()
        if ip not in hosts:
            continue
        nvt = result.find("nvt")
        if nvt is None:
            continue
        entries = [match.group().upper() for match in _CVE.finditer(nvt.findtext("cve", ""))]
        entries.extend(ref.get("id", "").upper() for ref in nvt.findall("./refs/ref") if ref.get("type", "").lower() == "cve")
        detections.update((hosts[ip], cve) for cve in entries if _CVE.fullmatch(cve))

    return detections, {
        "scan_start": scan_start,
        "scan_end": scan_end,
        "scan_seconds": (end_at - start_at).total_seconds(),
    }


def score_greenbone(xml_path: Path, gold: dict) -> dict:
    """Require a completed report and explicitly assessed asset/CVE pairs."""
    if not gold.get("feed_version") or not gold.get("snapshot_at"):
        raise ValueError("Record the Greenbone feed and collector snapshot versions")
    assessed = _pairs(gold["assessed"])
    affected = _pairs(gold["affected"])
    if not assessed or not affected <= assessed:
        raise ValueError("The audited set must cover each affected tuple")
    detections, metadata = read_greenbone_detections(xml_path.read_bytes(), gold["asset_by_ip"], {host for host, _ in assessed})
    return {
        "system": "Greenbone/OpenVAS",
        "snapshot_at": gold["snapshot_at"],
        "feed_version": gold["feed_version"],
        **metadata,
        **_metrics(detections, assessed, affected),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--gold", type=Path, required=True)
    parser.add_argument("--llm-findings", type=Path, help="JSON object mapping system names to affected host/CVE rows")
    args = parser.parse_args()
    gold = json.loads(args.gold.read_bytes())
    result = score_greenbone(args.report, gold)
    if args.llm_findings:
        assessed, affected = _pairs(gold["assessed"]), _pairs(gold["affected"])
        findings = json.loads(args.llm_findings.read_bytes())
        result["comparison"] = {system: _metrics(_pairs(rows), assessed, affected) for system, rows in findings.items()}
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

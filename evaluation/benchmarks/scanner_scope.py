"""Build network CVE questions and score all systems on the same reviewed pairs."""

import argparse
from collections import Counter, defaultdict
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import re
from time import perf_counter

import requests

from config.settings import get_settings
from evaluation.client import BenchmarkClient
from evaluation.greenbone_report import _metrics, _pairs, score_greenbone
from evaluation.lab_dataset import read_jsonl


CVE = re.compile(r"CVE-\d{4}-\d{4,}")
SYSTEM = """Bạn hỗ trợ tra cứu CVE cho phần mềm mạng. Dùng đúng các máy trong inventory.
Chỉ liệt kê cặp thiết bị và CVE mà bạn có căn cứ xác định ảnh hưởng. Hãy báo thiếu thông tin khi cần.
Ở chế độ inventory_only, nếu biết chắc thông tin từ kiến thức có sẵn, có thể dùng thông tin đó.
Ở chế độ frozen_evidence, chỉ dùng inventory và tài liệu được cấp. Tôn trọng phiên bản, component và điều kiện cấu hình.
Trả về đúng một JSON với findings là danh sách [host, cve] và unknown là danh sách tên host.
Ví dụ cấu trúc: {"findings":[],"unknown":["example-host"]}. Không dùng văn bản ngoài JSON."""


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _cohort(source):
    inventory, labels, evidence = {}, {}, {}
    for row in read_jsonl(source):
        if row["split"] != "test" or row["task"] != "applicability":
            continue
        facts = {item["host"]: item for item in row["facts"]}
        for host, fact in facts.items():
            previous = inventory.setdefault(host, fact)
            if previous != fact:
                raise ValueError(f"Conflicting facts for {host}")
        requested = CVE.search(row["question"])
        for host, status, cve, refs in row["gold"]:
            cve = cve or (requested.group() if requested else "")
            if not cve or cve.startswith("CVE-2099-"):
                continue
            pair = (host, cve)
            if labels.setdefault(pair, status) != status:
                raise ValueError(f"Conflicting gold label for {pair}")
            for document in row["evidence"]:
                if document["label"] in refs and document["cve"] == cve:
                    evidence.setdefault(cve, {"cve": cve, "product": facts[host]["product"],
                                              "url": document["url"], "text": document["text"]})
    if not labels or not evidence:
        raise ValueError("The held-out source must provide applicability labels and evidence")

    # The reviewed evidence identifies each advisory's product, allowing a reviewed lab
    # product mismatch to be scoped without inventing version ranges for the same product.
    for cve, document in evidence.items():
        for host, fact in inventory.items():
            if fact["product"] != document["product"] and fact["product"] != "Unbound":
                labels.setdefault((host, cve), "not_affected")

    questions = []

    def add(intent, question, hosts, cve=None):
        questions.append({"id": f"Q{len(questions) + 1:02}", "intent": intent, "question": question,
                          "hosts": list(hosts), "cve": cve})

    all_hosts = sorted(inventory)
    primary = sorted((host, cve) for (host, cve) in labels if cve in evidence
                     and inventory[host]["product"] == evidence[cve]["product"])
    for index, (host, cve) in enumerate(primary):
        question = (f"{cve} có ảnh hưởng đến {host} không?" if index % 2 == 0 else
                    f"Kiểm tra {host} có bị ảnh hưởng bởi {cve} không.")
        add("cve_device", question, [host], cve)
    for cve in sorted(evidence):
        add("cve_network", f"Trong mạng của tôi, {cve} ảnh hưởng tới máy nào?", all_hosts, cve)
    for index, host in enumerate(all_hosts):
        question = (f"Máy {host} bị ảnh hưởng bởi những CVE nào?" if index % 2 == 0 else
                    f"Liệt kê CVE ảnh hưởng đến phần mềm đang chạy trên {host}.")
        add("device_cves", question, [host])
    for hosts in (all_hosts, ["edge-a", "dns-east", "mail-a"], ["edge-c", "dns-west", "web-b"],
                  ["edge-d", "dns-spare", "mail-c"], ["client-b", "dns-east", "mail-a"]):
        if set(hosts) <= inventory.keys():
            add("network_cves", "Những máy nào trong mạng có CVE ảnh hưởng? Liệt kê theo từng máy.", hosts)
    if "test-resolver" in inventory:
        add("insufficient", "Máy test-resolver có bị ảnh hưởng bởi CVE-2023-3341 không?", ["test-resolver"], "CVE-2023-3341")
    for hosts in (all_hosts, ["edge-a"]):
        if set(hosts) <= inventory.keys():
            add("insufficient", "CVE-2099-99991 có ảnh hưởng đến thiết bị đã chọn không?", hosts, "CVE-2099-99991")

    return {"inventory_origin": "mock", "source_sha256": sha256(source.read_bytes()).hexdigest(),
            "inventory": inventory, "evidence": evidence, "questions": questions,
            "reviewed": [{"host": h, "cve": c, "label": v} for (h, c), v in sorted(labels.items())]}


def _scope(question, pairs):
    hosts, cve = set(question["hosts"]), question["cve"]
    return {(host, identifier) for host, identifier in pairs if host in hosts and (cve is None or identifier == cve)}


def _prompt(cohort, question, frozen_evidence):
    facts = [cohort["inventory"][host] for host in question["hosts"]]
    products = {fact["product"] for fact in facts}
    evidence = [document for cve, document in sorted(cohort["evidence"].items())
                if (question["cve"] == cve if question["cve"] else document["product"] in products)] if frozen_evidence else []
    return json.dumps({"mode": "frozen_evidence" if frozen_evidence else "inventory_only",
                       "question": question["question"], "inventory": facts, "evidence": evidence}, ensure_ascii=False)


def _prediction(text):
    clean = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.IGNORECASE)
    value = json.loads(clean)
    found, unknown = value["findings"], value["unknown"]
    if not isinstance(found, list) or not isinstance(unknown, list) or any(not isinstance(host, str) for host in unknown):
        raise ValueError("Invalid findings or unknown list")
    if any(not isinstance(row, list) or len(row) != 2 or not all(isinstance(x, str) for x in row)
           or not CVE.fullmatch(row[1].upper()) for row in found):
        raise ValueError("Invalid host/CVE pair")
    return {"findings": sorted({(host, cve.upper()) for host, cve in found}), "unknown": sorted(set(unknown))}


def _generate(cohort, destination, mode, settings):
    client = BenchmarkClient(settings, request_interval=6.2, max_retries=2)
    with destination.open("x", encoding="utf-8") as stream:
        for index, question in enumerate(cohort["questions"], 1):
            start, before = perf_counter(), len(client.attempts)
            row = {"id": question["id"], "findings": [], "unknown": [], "status": "ok"}
            if client.stop_reason:
                row.update(status="provider_unavailable", error=client.stop_reason)
            else:
                try:
                    row["answer"] = client.generate(SYSTEM, _prompt(cohort, question, mode == "rag_frozen_evidence"))
                    row.update(_prediction(row["answer"]))
                except requests.HTTPError as error:
                    row.update(status="provider_error", http_status=error.response.status_code if error.response is not None else None)
                except Exception as error:
                    row.update(status="invalid_output" if "answer" in row else "provider_error", error=type(error).__name__)
            row["seconds"] = perf_counter() - start
            row["attempts"] = client.attempts[before:]
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            stream.flush()
            print(f"{mode} {index}/{len(cohort['questions'])} {row['status']}", flush=True)


def _score(cohort, predictions):
    questions = {question["id"]: question for question in cohort["questions"]}
    if len(questions) != len(cohort["questions"]) or len(predictions) != len(questions) or {row["id"] for row in predictions} != questions.keys():
        raise ValueError("Predictions must cover the same question IDs exactly once")
    known = {(item["host"], item["cve"]) for item in cohort["reviewed"] if item["label"] != "unknown"}
    positive = {(item["host"], item["cve"]) for item in cohort["reviewed"] if item["label"] == "affected"}
    groups = defaultdict(Counter)
    for row in predictions:
        q = questions[row["id"]]
        assessed = _scope(q, known)
        expected = assessed & positive
        found = _scope(q, {tuple(pair) for pair in row["findings"]})
        metrics = _metrics(found, assessed, expected)
        for name in ("all", q["intent"]):
            group = groups[name]
            group["questions"] += 1
            good = row["status"] == "ok"
            group["valid_outputs"] += good
            group["out_of_audited_pairs"] += len(found - assessed)
            if assessed:
                group["scored_questions"] += 1
                group["assessed_pair_observations"] += len(assessed)
                group["exact_detected_set"] += good and found & assessed == expected
                group.update({key: metrics[key] for key in ("tp", "fp", "fn")})
            else:
                group["insufficient_questions"] += 1
                group["reported_unknown"] += good and bool(set(row["unknown"]) & set(q["hosts"])) and not found

    def ratio(n, d):
        return n / d if d else None

    return {key: {**values, "precision": ratio(values["tp"], values["tp"] + values["fp"]),
                  "recall": ratio(values["tp"], values["tp"] + values["fn"]),
                  "f1": ratio(2 * values["tp"], 2 * values["tp"] + values["fp"] + values["fn"])}
            for key, values in groups.items()}


def _scanner_rows(cohort, xml, gold):
    if cohort.get("inventory_origin") != "lab":
        raise ValueError("A real scan must be joined to the corresponding lab inventory")
    if not cohort.get("snapshot_at") or gold.get("snapshot_at") != cohort["snapshot_at"]:
        raise ValueError("The scanner gold must identify the same collector snapshot time")
    fingerprint = sha256(json.dumps(cohort["inventory"], sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    if gold.get("inventory_sha256") != fingerprint:
        raise ValueError("The scanner gold and question cohort must use the same inventory snapshot")
    if set(gold["asset_by_ip"].values()) != set(cohort["inventory"]):
        raise ValueError("The scanner report and question cohort must use the same asset scope")
    known = {(item["host"], item["cve"]) for item in cohort["reviewed"] if item["label"] != "unknown"}
    affected = {(item["host"], item["cve"]) for item in cohort["reviewed"] if item["label"] == "affected"}
    if _pairs(gold["assessed"]) != known or _pairs(gold["affected"]) != affected:
        raise ValueError("The scanner and LLM must use identical reviewed device/CVE pairs")
    result = score_greenbone(xml, gold)
    detected = (affected - _pairs(result["false_negatives"])) | _pairs(result["false_positives"]) | _pairs(result["outside_assessed_pairs"])
    return [{"id": q["id"], "findings": sorted(_scope(q, detected)), "unknown": [], "status": "ok"}
            for q in cohort["questions"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--frozen-cases", type=Path)
    inputs.add_argument("--cohort", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--mode", choices=("inventory_only", "rag_frozen_evidence"))
    parser.add_argument("--scanner-xml", type=Path)
    parser.add_argument("--scanner-gold", type=Path)
    args = parser.parse_args()
    if bool(args.scanner_xml) != bool(args.scanner_gold):
        parser.error("Provide the scanner XML and reviewed gold together")
    cohort = _cohort(args.frozen_cases) if args.frozen_cases else json.loads(args.cohort.read_bytes())
    args.out.mkdir(parents=True, exist_ok=True)
    packet = args.out / "cohort.json"
    if packet.exists() and json.loads(packet.read_bytes()) != cohort:
        parser.error("The output directory already holds a different cohort")
    if not packet.exists():
        write_json(packet, cohort)
    print(f"Frozen scope has {len(cohort['questions'])} questions and {len(cohort['inventory'])} devices.", flush=True)
    if args.mode:
        settings = replace(get_settings(), llm_max_output_tokens=1024)
        predictions = args.out / f"{args.mode}.jsonl"
        if predictions.exists():
            parser.error(f"Predictions already exist: {predictions}")
        meta = args.out / f"{args.mode}-model.json"
        write_json(meta, {"provider": settings.llm_provider, "mode": args.mode,
                          "model": BenchmarkClient(settings, 0, 0).model_name(),
                          "cohort_sha256": sha256(packet.read_bytes()).hexdigest()})
        _generate(cohort, predictions, args.mode, settings)
    if args.scanner_xml:
        rows = _scanner_rows(cohort, args.scanner_xml, json.loads(args.scanner_gold.read_bytes()))
        write_json(args.out / "greenbone.json", rows)
    reports = {}
    for mode in ("inventory_only", "rag_frozen_evidence"):
        path = args.out / f"{mode}.jsonl"
        if path.exists():
            rows = read_jsonl(path)
            if len(rows) == len(cohort["questions"]):
                reports[mode] = _score(cohort, rows)
    scanner = args.out / "greenbone.json"
    reports["greenbone"] = _score(cohort, json.loads(scanner.read_bytes())) if scanner.exists() else None
    write_json(args.out / "result.json", reports)


if __name__ == "__main__":
    main()

"""Run and score matched RAG and Greenbone cases on frozen device inventories."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import csv
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import re
from time import perf_counter
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import requests

from collector.models import CollectorInventory
from config.settings import PROJECT_ROOT, Settings, get_settings
from data_pipeline.process import processed_snapshot_paths
from evaluation.benchmarks.greenbone_report import read_greenbone_detections
from rag.generation.client import LLMClient
from rag.generation.pipeline import RAG


ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
TASKS = {"device_cve", "device_findings", "affected_devices"}
PREDICTION_COLUMNS = ("case_id", "device_id", "cve_id", "prediction", "reason")


@dataclass(frozen=True)
class Case:
    case_id: str
    task: str
    device_id: str
    cve_id: str
    question: str

    def includes(self, pair: tuple[str, str]) -> bool:
        return (not self.device_id or pair[0] == self.device_id) and (not self.cve_id or pair[1] == self.cve_id)


@dataclass(frozen=True)
class Dataset:
    directory: Path
    manifest: dict[str, Any]
    cases: list[Case]
    gold: dict[tuple[str, str], str]
    inputs: dict[str, str]
    snapshot_at: datetime
    inventory: CollectorInventory | None


class RunLLM(LLMClient):
    """Count successful generation calls separately from retrieval outcomes."""

    def __init__(self, settings: Settings, allow_remote: bool) -> None:
        super().__init__(settings)
        self.allow_remote = allow_remote
        self.local_url = os.getenv("BENCHMARK_LOCAL_LLM_URL", "").strip().rstrip("/")
        self.local_model = os.getenv("BENCHMARK_LOCAL_LLM_MODEL", "").strip()
        self.local_revision = os.getenv("BENCHMARK_LOCAL_LLM_REVISION", "").strip()
        if self.local_url:
            url = urlsplit(self.local_url)
            if (url.scheme not in {"http", "https"} or url.hostname not in {"127.0.0.1", "::1"}
                    or url.username is not None or url.query or url.fragment or not self.local_model):
                raise ValueError("Set a loopback chat-completions base URL and its local model name")
        self.attempted = 0
        self.completed = 0
        self.skipped = 0

    def generate(self, system_prompt: str, user_prompt: str, provider: str | None = None) -> str:
        self.attempted += 1
        selected = provider or self.settings.llm_provider
        if self.local_url:
            with requests.Session() as session:
                session.trust_env = False
                response = session.post(f"{self.local_url}/chat/completions", json={
                    "model": self.local_model, "temperature": 0, "seed": 7,
                    "max_tokens": self.settings.llm_max_output_tokens,
                    "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
                }, timeout=self.settings.llm_timeout, allow_redirects=False)
                response.raise_for_status()
                answer = response.json()["choices"][0]["message"]["content"].strip()
                if not answer:
                    raise RuntimeError("Local model returned an empty response")
        elif not self.allow_remote and (selected != "ollama" or not _is_local_ollama(self.settings)):
            self.skipped += 1
            raise RuntimeError("Remote generation is disabled for the network benchmark")
        else:
            answer = super().generate(system_prompt, user_prompt, provider)
        self.completed += 1
        return answer


def _is_local_ollama(settings: Settings) -> bool:
    return urlsplit(settings.ollama_url or "http://127.0.0.1:11434").hostname in {"127.0.0.1", "localhost", "::1"}


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _digest(value: bytes) -> str:
    return sha256(value).hexdigest()


def _path(value: str) -> Path:
    return PROJECT_ROOT / Path(value).expanduser()


def _runs_dir() -> Path:
    return _path(os.getenv("BENCHMARK_RUNS_DIR", "artifacts/network-comparison"))


def _csv(data: bytes) -> list[dict[str, str]]:
    return list(csv.DictReader(StringIO(data.decode("utf-8-sig"), newline="")))


def load_dataset(dataset_id: str) -> Dataset:
    if not ID.fullmatch(dataset_id):
        raise ValueError("Invalid dataset ID")
    directory = _path(os.getenv("BENCHMARK_DATA_DIR", "data/benchmarks/rag-greenbone")) / dataset_id
    files = {name: (directory / name).read_bytes() for name in ("manifest.json", "cases.csv", "gold.csv")}
    manifest = json.loads(files["manifest.json"])
    devices = set(manifest["devices"])
    snapshot_at = datetime.fromisoformat(manifest["snapshot_at"])
    if (not devices or len(devices) != len(manifest["devices"]) or snapshot_at.tzinfo is None
            or manifest["origin"] not in {"lab", "fixture"}):
        raise ValueError("Dataset requires registered devices, an origin and a timestamp with timezone")
    cases = [Case(**row) for row in _csv(files["cases.csv"])]
    if not cases or len({case.case_id for case in cases}) != len(cases):
        raise ValueError("Dataset requires unique case IDs")
    for case in cases:
        expected = {"device_cve": (True, True), "device_findings": (True, False), "affected_devices": (False, True)}
        if (case.task not in TASKS or not ID.fullmatch(case.case_id) or not case.question.strip()
                or (bool(case.device_id), bool(case.cve_id)) != expected[case.task]
                or (case.device_id and case.device_id not in devices) or (case.cve_id and not CVE.fullmatch(case.cve_id))):
            raise ValueError(f"Invalid benchmark case: {case.case_id}")
    gold = {}
    for row in _csv(files["gold.csv"]):
        pair = row["device_id"], row["cve_id"]
        if (pair in gold or pair[0] not in devices or not CVE.fullmatch(pair[1])
                or row["label"] not in {"affected", "not_affected", "unknown"}
                or (row["label"] != "unknown" and not row["source_url"])):
            raise ValueError(f"Invalid or duplicate gold row: {pair}")
        gold[pair] = row["label"]
    if any(not any(case.includes(pair) for pair in gold) for case in cases):
        raise ValueError("Every case needs a gold row or an explicit unknown candidate")

    inventory = None
    if manifest["origin"] == "lab":
        path = _path(os.getenv("BENCHMARK_SNAPSHOT_FILE") or manifest["snapshot_file"])
        raw = path.read_bytes()
        if _digest(raw) != manifest["snapshot_sha256"]:
            raise ValueError("Collector snapshot does not match the frozen dataset")
        files["snapshot"] = raw
        payload = json.loads(raw)
        inventory = CollectorInventory.model_validate(payload.get("collector_snapshot", payload))
        if set(item.device_id for item in inventory.snapshots) != devices or set(item.device_id for item in inventory.devices) != devices:
            raise ValueError("Collector inventory does not match the dataset devices")
    return Dataset(directory, manifest, cases, gold, {key: _digest(value) for key, value in files.items()}, snapshot_at, inventory)


def _greenbone(dataset: Dataset) -> tuple[set[tuple[str, str]] | None, dict[str, Any], bytes | None]:
    if dataset.inventory is None:
        raw = (dataset.directory / "greenbone.xml").read_bytes()
        hosts = dataset.manifest["fixture_asset_by_ip"]
        provenance = {"origin": "fixture", "feed_version": "fixture"}
    else:
        xml_path, meta_path = os.getenv("BENCHMARK_GREENBONE_XML"), os.getenv("BENCHMARK_GREENBONE_META")
        if not xml_path and not meta_path:
            return None, {"status": "not_run", "reason": "missing_real_xml"}, None
        if not xml_path or not meta_path:
            raise ValueError("Configure both the Greenbone XML and its metadata")
        raw = _path(xml_path).read_bytes()
        meta = json.loads(_path(meta_path).read_bytes())
        if (meta.get("origin") != "greenbone_export" or not meta.get("feed_version")
                or meta.get("snapshot_sha256") != dataset.inputs["snapshot"]
                or meta.get("xml_sha256") != _digest(raw)):
            raise ValueError("Greenbone report metadata does not match the XML and frozen Collector snapshot")
        hosts = {snapshot.management_ip: snapshot.device_id for snapshot in dataset.inventory.snapshots}
        provenance = {"origin": "greenbone_export", "feed_version": meta["feed_version"]}
    detections, times = read_greenbone_detections(raw, hosts, set(dataset.manifest["devices"]))
    return detections, {"status": "completed", "xml_sha256": _digest(raw), **provenance, **times}, raw


def check_inputs(dataset_id: str) -> dict[str, Any]:
    """Validate the frozen files and report without invoking a model or recording a score."""
    dataset = load_dataset(dataset_id)
    detections, meta, _ = _greenbone(dataset)
    counts = {label: list(dataset.gold.values()).count(label) for label in ("affected", "not_affected", "unknown")}
    return {
        "dataset_id": dataset_id, "origin": dataset.manifest["origin"],
        "snapshot_at": dataset.snapshot_at.isoformat(), "devices": len(dataset.manifest["devices"]),
        "cases": len(dataset.cases), "unique_gold_pairs": counts, "greenbone": meta,
        "reported_pairs": len(detections) if detections is not None else None,
        "has_reviewed_positives": bool(counts["affected"]),
        "real_report_loaded": meta.get("origin") == "greenbone_export",
    }


def _rag(
    dataset: Dataset, llm_factory: Callable[[Settings], RunLLM] | None = None,
) -> tuple[RAG, RunLLM, set[str], dict[str, Any]]:
    assert dataset.inventory is not None
    settings = replace(
        get_settings(), processed_data_dir=_path(dataset.manifest["kb_dir"]),
        product_config_file=_path(dataset.manifest["product_catalog"]),
        rag_retrieval_mode=dataset.manifest["retrieval_mode"],
    )
    manifest = settings.processed_manifest.read_bytes()
    # The regular loader verifies the recorded hashes of the actual chunks and records.
    processed_snapshot_paths(settings)
    products = {item["product_id"] for item in json.loads(manifest)["products"]}
    allow_remote = os.getenv("BENCHMARK_ALLOW_REMOTE_LLM") == "1"
    if not allow_remote and settings.rag_scope_model and not _is_local_ollama(settings):
        raise ValueError("The benchmark scope router requires a local Ollama server unless remote inference is enabled")
    llm = llm_factory(settings) if llm_factory else RunLLM(settings, allow_remote)
    rag = RAG(settings, llm=llm, frozen_inventory=dataset.inventory, inventory_reference_time=dataset.snapshot_at)
    return rag, llm, products, {
        "kb_sha256": _digest(manifest), "prompts_sha256": _digest(_json_bytes(rag.prompts)),
        "catalog_sha256": _digest(settings.product_config_file.read_bytes()),
        "provider": "local_chat" if llm.local_url else settings.llm_provider,
        "model": llm.local_model or llm.model_name(), "model_revision": llm.local_revision or None,
        "router": settings.rag_scope_model,
        "mode": settings.rag_retrieval_mode, "top_k": settings.top_k, "context_chars": settings.context_max_chars,
        "max_output_tokens": settings.llm_max_output_tokens, "embedding_model": settings.embedding_model,
        "embedding_provider": settings.embedding_provider, "qdrant_collection": settings.qdrant_collection,
        "generation_access": "loopback" if llm.local_url else "configured_provider" if allow_remote else "local_only",
        "sampling": {"temperature": 0, "seed": 7} if llm.local_url else None,
        "kb_products": sorted(products),
    }


def _affected(response: dict[str, Any], device: str, case: Case) -> set[str]:
    if (response.get("device") or {}).get("device_id") != device:
        return set()
    affected = {cve for cve in response.get("affected_cves", []) if CVE.fullmatch(cve)}
    if (case.cve_id and response.get("status") == "answered" and response.get("verdict") == "affected"
            and case.cve_id in response.get("asserted_cves", [])):
        affected.add(case.cve_id)
    return affected


def _rag_prediction(response: dict[str, Any], device: str, case: Case, cve: str) -> tuple[str, str]:
    if cve in _affected(response, device, case):
        return "detected", "rag_affected"
    status = response.get("status", "invalid_response")
    if status != "answered":
        inventory_status = response.get("inventory_status")
        reason = response.get("output_error") or response.get("verdict_source")
        return "unknown", reason or (inventory_status if inventory_status and inventory_status != "ready" else status)
    if (response.get("device") or {}).get("device_id") != device:
        return "unknown", "device_mismatch"
    if case.cve_id:
        if response.get("verdict") == "not_affected" and cve in response.get("asserted_cves", []):
            return "not_detected", "rag_not_affected"
        return "unknown", "pair_not_adjudicated"
    return "not_detected", "not_listed"


def _rows(dataset: Dataset, cases: list[Case], native: dict, detected: set | None) -> list[dict[str, Any]]:
    rows = []
    for case in cases:
        outputs = native[case.case_id]
        pairs = {pair for pair in dataset.gold if case.includes(pair)}
        pairs.update((device, cve) for device, response in outputs.items() for cve in _affected(response, device, case)
                     if case.includes((device, cve)))
        pairs.update(pair for pair in detected or () if case.includes(pair))
        for device, cve in sorted(pairs):
            prediction, reason = _rag_prediction(outputs[device], device, case, cve)
            scanner = None if detected is None else "detected" if (device, cve) in detected else "not_detected"
            rows.append({
                "case_id": case.case_id, "task": case.task, "device_id": device, "cve_id": cve,
                "gold": dataset.gold.get((device, cve), "unreviewed"), "rag": prediction, "rag_reason": reason,
                "greenbone": scanner, "greenbone_reason": {None: "not_run", "detected": "xml_finding",
                                                            "not_detected": "absent_in_report"}[scanner],
            })
    return rows


def _metrics(rows: list[dict[str, Any]], system: str) -> dict[str, Any]:
    known = [row for row in rows if row["gold"] in {"affected", "not_affected"}]
    positive = sum(row["gold"] == "affected" for row in known)
    tp = sum(row["gold"] == "affected" and row[system] == "detected" for row in known)
    fp = sum(row["gold"] == "not_affected" and row[system] == "detected" for row in known)
    fn = positive - tp
    return {
        "assessed": len(known), "affected": positive, "tp": tp, "fp": fp, "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / positive if positive else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if positive else None,
        "abstained": sum(row[system] == "unknown" for row in known),
        "unreviewed_findings": sum(row[system] == "detected" for row in rows if row["gold"] not in {"affected", "not_affected"}),
    }


def _prediction_csv(rows: list[dict[str, Any]], system: str) -> list[dict[str, Any]]:
    return [{"case_id": row["case_id"], "device_id": row["device_id"], "cve_id": row["cve_id"],
             "prediction": row[system] or "unknown", "reason": row[system + "_reason"]} for row in rows]


def _write_csv(path: Path, rows: list[dict[str, Any]], columns: Any) -> None:
    with path.open("x", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def read_run(run_id: UUID) -> dict[str, Any]:
    return json.loads((_runs_dir() / str(run_id) / "run.json").read_bytes())


def _changes(previous: dict, rows: list[dict[str, Any]]) -> list[dict]:
    key_fields = ("case_id", "device_id", "cve_id")
    before = {tuple(row[key] for key in key_fields): row for row in previous["rows"]}
    after = {tuple(row[key] for key in key_fields): row for row in rows}
    selected = {row["case_id"] for row in rows}

    def outcome(table, key, system):
        row = table.get(key, {})
        return {"prediction": row.get(system), "reason": row.get(system + "_reason")}

    return [
        {**dict(zip(key_fields, key)), "system": system, "previous": outcome(before, key, system),
         "current": outcome(after, key, system)}
        for key in sorted(before.keys() | after.keys())
        if key[0] in selected
        for system in ("rag", "greenbone")
        if outcome(before, key, system) != outcome(after, key, system)
    ]


def run_comparison(
    dataset_id: str, case_ids: list[str] | None = None, baseline_run_id: UUID | None = None, *,
    llm_factory: Callable[[Settings], RunLLM] | None = None, generation_metadata: dict[str, Any] | None = None,
) -> dict:
    dataset = load_dataset(dataset_id)
    cases = {case.case_id: case for case in dataset.cases}
    ids = list(cases) if case_ids is None else case_ids
    if not ids or len(set(ids)) != len(ids) or set(ids) - cases.keys():
        raise ValueError("Select unique, known case IDs")
    selected = [cases[case_id] for case_id in ids]
    scanner, greenbone_meta, raw_xml = _greenbone(dataset)
    if dataset.inventory is None:
        fixture = (dataset.directory / "rag-fixture.json").read_bytes()
        recorded = json.loads(fixture)
        rag_meta = {"origin": "fixture", "fixture_sha256": _digest(fixture)}
    else:
        rag, llm, products, rag_meta = _rag(dataset, llm_factory)
        rag_meta.update(generation_metadata or {})
        rag_meta["origin"] = "live_rag"
        running = {snapshot.device_id: {item.product_id for item in snapshot.software if item.running is True}
                   for snapshot in dataset.inventory.snapshots}

    fingerprint = _digest(_json_bytes({"dataset": dataset_id, "files": dataset.inputs, "rag": rag_meta, "greenbone": greenbone_meta}))
    baseline = read_run(baseline_run_id) if baseline_run_id else None
    if baseline and (baseline["input_sha256"] != fingerprint or set(ids) - set(baseline["case_ids"])):
        raise ValueError("Baseline must contain the selected cases and the same dataset, report and model configuration")

    native: dict[str, dict] = {}
    timings = {}
    for case in selected:
        devices = [case.device_id] if case.device_id else dataset.manifest["devices"]
        case_start = perf_counter()
        outputs = {}
        for device in devices:
            if dataset.inventory is None:
                outputs[device] = recorded[case.case_id][device]
            elif running[device] and not running[device] & products:
                outputs[device] = {"status": "kb_product_unavailable"}
            else:
                question = (case.question if case.device_id else
                            f"Does {case.cve_id} affect the software running on {device}?")
                try:
                    outputs[device] = rag.ask(question, device_id=device)
                except Exception as exc:
                    outputs[device] = {"status": "error", "error_type": type(exc).__name__}
        native[case.case_id] = outputs
        timings[case.case_id] = round(perf_counter() - case_start, 4) if dataset.inventory is not None else None

    rows = _rows(dataset, selected, native, scanner)
    groups = {task: [row for row in rows if row["task"] == task] for task in sorted({case.task for case in selected})}
    groups["all"] = rows

    def scores(group):
        return {"rag": _metrics(group, "rag"), "greenbone": _metrics(group, "greenbone") if scanner is not None else None}

    run_id = uuid4()
    result = {
        "run_id": str(run_id), "created_at": datetime.now(timezone.utc).isoformat(), "dataset_id": dataset_id,
        "origin": dataset.manifest["origin"], "snapshot_at": dataset.snapshot_at.isoformat(),
        "case_ids": ids, "inputs": dataset.inputs, "input_sha256": fingerprint, "rag": rag_meta, "greenbone": greenbone_meta,
        "summary": {task: scores(group) for task, group in groups.items()},
        "case_scores": {case_id: scores([row for row in rows if row["case_id"] == case_id]) for case_id in ids},
        "rag_elapsed_seconds": timings, "rows": rows,
        "generation_calls": ({"attempted": llm.attempted, "completed": llm.completed, "skipped": llm.skipped}
                             if dataset.inventory is not None else None),
        "baseline_run_id": str(baseline_run_id) if baseline_run_id else None,
        "changes": _changes(baseline, rows) if baseline else [],
    }
    directory = _runs_dir() / str(run_id)
    directory.mkdir(parents=True, exist_ok=False)
    for system in ("rag", "greenbone"):
        _write_csv(directory / f"{system}_predictions.csv", _prediction_csv(rows, system), PREDICTION_COLUMNS)
    _write_csv(directory / "comparison.csv", rows, rows[0].keys())
    (directory / "rag-raw.json").write_bytes(_json_bytes(native))
    if raw_xml is not None:
        (directory / "greenbone-raw.xml").write_bytes(raw_xml)
    pending = directory / "run.pending"
    pending.write_bytes(_json_bytes(result))
    pending.replace(directory / "run.json")
    return result


def describe_dataset(dataset_id: str) -> dict:
    dataset = load_dataset(dataset_id)
    return {"dataset_id": dataset_id, "origin": dataset.manifest["origin"], "snapshot_at": dataset.snapshot_at.isoformat(),
            "cases": [asdict(case) for case in dataset.cases]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-id", default="aws-20261218")
    parser.add_argument("--case-id", action="append")
    parser.add_argument("--baseline-run-id", type=UUID)
    parser.add_argument("--check-inputs", action="store_true", help="Check inventory, gold and exported XML without calling models")
    args = parser.parse_args()
    try:
        if args.check_inputs:
            if args.case_id or args.baseline_run_id:
                parser.error("--check-inputs checks the whole dataset without a baseline")
            print(json.dumps(check_inputs(args.dataset_id), indent=2))
            return
        result = run_comparison(args.dataset_id, args.case_id, args.baseline_run_id)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Benchmark setup failed: {exc}\n")
    print(json.dumps({"run_id": result["run_id"], "rag": result["rag"], "greenbone": result["greenbone"],
                      "generation_calls": result["generation_calls"],
                      "summary": result["summary"]}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

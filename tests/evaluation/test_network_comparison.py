import csv
import json
from unittest.mock import Mock
from uuid import UUID

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from api.benchmark import router
from config.settings import PROJECT_ROOT, Settings
from evaluation.benchmarks.kaggle_network_generation import KaggleGeneration
from evaluation.benchmarks import network_comparison
from evaluation.benchmarks.network_comparison import RunLLM, read_run, run_comparison


def test_check_inputs_distinguishes_demo_and_rejects_ambiguous_exports(monkeypatch):
    from evaluation.benchmarks.greenbone_report import read_greenbone_detections

    monkeypatch.setattr(network_comparison, "_rag", Mock(side_effect=AssertionError("unexpected model")))
    result = network_comparison.check_inputs("demo")
    assert not result["real_report_loaded"] and result["reported_pairs"] == 1
    dataset = network_comparison.load_dataset("demo")
    hosts = dataset.manifest["fixture_asset_by_ip"]
    xml = (dataset.directory / "greenbone.xml").read_text().split("?>")[-1]
    wrapped = f'<reports xmlns="urn:gmp">{xml}</reports>'.encode()
    assert len(read_greenbone_detections(wrapped, hosts, set(hosts.values()))[0]) == 1
    with pytest.raises(ValueError, match="completed Greenbone"):
        read_greenbone_detections(f"<reports>{xml}{xml}</reports>".encode(), hosts, set(hosts.values()))


def test_demo_exports_shared_rows_and_replays_a_single_case(tmp_path, monkeypatch):
    monkeypatch.setenv("BENCHMARK_RUNS_DIR", str(tmp_path))
    full = run_comparison("demo")
    run_id = UUID(full["run_id"])
    single = run_comparison("demo", ["D01"], run_id)

    assert full["greenbone"]["origin"] == "fixture"
    assert full["summary"]["all"]["rag"]["tp"] == 2
    assert full["summary"]["all"]["rag"]["abstained"] == 1
    assert single["case_scores"]["D01"] == full["case_scores"]["D01"]
    assert single["changes"] == []
    assert single["run_id"] != full["run_id"]
    assert read_run(run_id) == full

    def csv_rows(system):
        with (tmp_path / str(run_id) / f"{system}_predictions.csv").open(encoding="utf-8-sig", newline="") as file:
            reader = csv.DictReader(file)
            return reader.fieldnames, [(r["case_id"], r["device_id"], r["cve_id"]) for r in reader]

    assert csv_rows("rag") == csv_rows("greenbone")


def test_benchmark_routes_allow_case_selection_and_saved_results(tmp_path, monkeypatch):
    monkeypatch.setenv("BENCHMARK_RUNS_DIR", str(tmp_path))
    app = FastAPI()
    app.include_router(router)

    with TestClient(app) as client:
        cases = client.get("/benchmark/datasets/demo/cases").json()["cases"]
        assert {case["case_id"] for case in cases} == {"D01", "D02", "D03"}
        response = client.post("/benchmark/compare", json={"dataset_id": "demo", "case_ids": ["D02"]})
        assert response.status_code == 200
        result = response.json()
        rows = result["rows"]
        assert {row["case_id"] for row in rows} == {"D02"}
        assert {row["greenbone"] for row in rows} == {"not_detected"}
        assert client.get(f"/benchmark/runs/{result['run_id']}").json() == result
        assert client.post("/benchmark/compare", json={"dataset_id": "demo", "case_ids": ["nope"]}).status_code == 422


def test_public_lab_summary_keeps_unknown_labels_separate():
    summary = PROJECT_ROOT / "data/nt539/end_to_end/aws_check.json"
    counts = json.loads(summary.read_bytes())["unique_gold_pairs"]
    assert counts == {"affected": 0, "not_affected": 2, "unknown": 8}


def test_aws_gold_keeps_unreviewed_pairs_separate():
    path = PROJECT_ROOT / "data/benchmarks/rag-greenbone/aws-20261218/gold.csv"
    if not path.is_file():
        pytest.skip("Private lab labels are optional and excluded from the public dataset")
    with path.open(encoding="utf-8-sig", newline="") as file:
        labels = [row["label"] for row in csv.DictReader(file)]
    assert labels.count("not_affected") == 2
    assert labels.count("unknown") == 8


def test_local_generation_uses_loopback_and_disables_proxies(monkeypatch):
    monkeypatch.setenv("BENCHMARK_LOCAL_LLM_URL", "http://127.0.0.1:8091/v1")
    monkeypatch.setenv("BENCHMARK_LOCAL_LLM_MODEL", "local-test")
    response = Mock()
    response.json.return_value = {"choices": [{"message": {"content": "answer"}}]}
    session = Mock()
    session.post.return_value = response
    context = Mock()
    context.__enter__ = Mock(return_value=session)
    context.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(network_comparison.requests, "Session", lambda: context)

    model = RunLLM(Settings(llm_provider="groq"), allow_remote=False)
    assert model.generate("system", "question") == "answer"
    assert session.trust_env is False
    assert session.post.call_args.args == ("http://127.0.0.1:8091/v1/chat/completions",)
    assert session.post.call_args.kwargs["allow_redirects"] is False
    assert session.post.call_args.kwargs["json"]["temperature"] == 0
    assert model.attempted == model.completed == 1


def test_kaggle_capture_anonymizes_device_and_replays_only_matching_prompt():
    jobs = {}
    aliases = {"DNS": "BENCH-NODE-01"}
    protected = ["192.0.2.1", "internal-boot-id"]
    capture = KaggleGeneration(Settings(), aliases, protected, jobs)
    prompt = ("Question:\nDoes CVE-2099-0001 affect DNS?\n\nEvidence:\n"
              "Collector inventory: DNS is running named from bind version 9.\nPublic DNS advisory.")
    with pytest.raises(RuntimeError, match="captured"):
        capture.generate("system", prompt)
    key, messages = next(iter(jobs.items()))
    assert messages[1]["content"].count("BENCH-NODE-01") == 2
    assert "Public DNS advisory" in messages[1]["content"]
    with pytest.raises(ValueError, match="raw inventory"):
        capture.generate("system", prompt + " 192.0.2.1")
    replay = KaggleGeneration(Settings(), aliases, protected, jobs, {key: "BENCH-NODE-01 answer"})
    assert replay.generate("system", prompt) == "DNS answer"
    with pytest.raises(RuntimeError, match="did not produce"):
        replay.generate("system", prompt + " Changed.")

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from api.main import app, get_rag
from collector.mock_api import create_mock_app
from collector.models import DeviceSnapshot, SoftwareFacts
from collector.server import create_app, token_digest
from collector.store import SnapshotStore
from config.settings import DEFAULT_PRODUCT_CONFIG, Settings
from data_pipeline.chunker import create_chunks
from data_pipeline.schemas import SourceReference, VersionRule, VulnerabilityRecord
from rag.generation.pipeline import RAG


QUESTION = "What version of OpenSSH is our SSH server running, and does it need to be upgraded?"
CVE = "CVE-2024-0001"
SOURCE = "https://example.test/advisory"


@pytest.fixture
def device_api(tmp_path, monkeypatch):
    inventory_file = tmp_path / "summary.json"
    settings = Settings(
        collector_url="", collector_snapshot_file=inventory_file, collector_max_age_seconds=60,
        processed_data_dir=tmp_path / "processed", product_config_file=DEFAULT_PRODUCT_CONFIG,
        default_product_id="fortios", rag_retrieval_mode="default",
    )
    rule = VersionRule(source_id="vendor", authority="vendor", status="affected", exact_versions=("9.7p1",), literal_exact=True,
                       fixed_versions=("9.8p1",), evidence_text="OpenSSH 9.7p1 is affected. OpenSSH 9.8p1 fixes this CVE.")
    record = VulnerabilityRecord(
        record_id=f"openssh:{CVE}", vulnerability_id=CVE, product_id="openssh", vendor="openbsd",
        product="openssh", display_name="OpenSSH",
        sources=(SourceReference(source_id="vendor", authority="vendor", source_type="advisory", url=SOURCE),),
        applicability=(rule,), effective_rules=(rule,),
    )
    for path, values in ((settings.structured_file("openssh"), [record]), (settings.chunks_file("openssh"), create_chunks(record))):
        path.parent.mkdir(parents=True)
        path.write_text("".join(item.model_dump_json() + "\n" for item in values), encoding="utf-8")
    settings.processed_manifest.write_text(json.dumps({"products": [
        {"product_id": "openssh", "structured_path": "structured/openssh/vulnerabilities.jsonl", "chunks_path": "chunks/openssh/chunks.jsonl"},
        {"product_id": "fortios", "structured_path": "other-product-unavailable.jsonl", "chunks_path": "other-chunks-unavailable.jsonl"},
    ]}), encoding="utf-8")
    llm = Mock()
    llm.generate.return_value = json.dumps({
        "verdict": "affected", "answer": f"Your SSH server runs OpenSSH 9.7p1. {CVE} is fixed in 9.8p1 [S1].",
        "asserted_cves": [CVE],
    })
    monkeypatch.setitem(app.dependency_overrides, get_rag, lambda: RAG(settings, llm=llm))

    def observe(device_ids=("SSH-A",), seconds_old=0, component="sshd"):
        registry = {device: {"product_id": "openssh", "version": "9.7p1", "ip": "192.0.2.1"} for device in device_ids}
        store = SnapshotStore(tmp_path / "inventory", registry)
        for device in device_ids:
            store.save(DeviceSnapshot(
                device_id=device, collected_at=datetime.now(timezone.utc) - timedelta(seconds=seconds_old),
                boot_id="internal-boot-id", management_ip=registry[device]["ip"], collection_status="collected", os={},
                software=[SoftwareFacts(product_id="openssh", component=component, version="9.7p1", running=True,
                                        binary_sha256="a" * 64, evidence={"scope": "experiment_target"})],
            ))
        inventory_file.write_text(json.dumps({"collector_snapshot": store.freeze()}), encoding="utf-8")
        return store

    with TestClient(app) as client:
        yield client, llm, observe, settings


def test_ask_uses_observed_version_and_cites_upgrade_advisory(device_api):
    client, llm, observe, _ = device_api
    observe()
    response = client.post("/ask", json={"question": QUESTION})
    assert response.status_code == 200
    result = response.json()
    assert result["device"]["version"] == "9.7p1"
    assert result["parsed_query"]["intent"] == "version_inventory"
    assert result["citations"][0]["url"] == SOURCE
    prompt = llm.generate.call_args.args[1]
    assert QUESTION in prompt and "sshd from openssh version 9.7p1" in prompt
    assert "192.0.2.1" not in prompt and "internal-boot-id" not in prompt
    assert result["matches"][0]["status"] == "affected"
    assert set(client.get("/openapi.json").json()["paths"]) == {"/ask"}
    assert client.post("/chat", json={"question": QUESTION}).status_code == 404


def test_ask_requests_current_inventory_without_llm(device_api):
    client, llm, observe, _ = device_api
    observe(("SSH-A",), seconds_old=90)
    result = client.post("/ask", json={"question": QUESTION}).json()
    assert result["inventory_status"] == "incomplete" and result["verdict"] == "insufficient_evidence"
    assert result["candidate_device_ids"] == ["SSH-A"]
    llm.generate.assert_not_called()


def test_product_on_several_devices_lists_each_device_without_llm(device_api):
    client, llm, observe, _ = device_api
    observe(("SSH-A", "SSH-B"))
    result = client.post("/ask", json={"question": QUESTION}).json()
    assert result["answer_format"] == "structured_fleet" and result["routing_reason"] == "inventory_product"
    assert [(d["device_id"], d["version"], d["status"]) for d in result["devices"]] == [
        ("SSH-A", "9.7p1", "answered"), ("SSH-B", "9.7p1", "answered")]
    assert result["affected_cves"] == [CVE] and result["citations"][0]["source_id"] == "S1"
    assert all(d["source_ids"] == ["S1"] for d in result["devices"]), result["devices"]
    llm.generate.assert_not_called()


def test_ask_targets_named_server_and_uses_collector_version_over_question(device_api):
    client, _, observe, _ = device_api
    observe(("SSH-A", "SSH-B"))
    result = client.post("/ask", json={"question": f"Does {CVE} affect SSH-B? I thought version 8.0p1 was installed."}).json()
    assert result["device"]["device_id"] == "SSH-B"
    assert result["parsed_query"]["version"] == "9.7p1"
    assert result["parsed_query"]["intent"] == "vulnerability_check"


def test_ask_returns_observed_version_when_no_advisory_applies(device_api):
    client, llm, observe, _ = device_api
    observe()
    result = client.post("/ask", json={"question": "Does CVE-2024-9999 affect our SSH server?"}).json()
    assert result["device"]["version"] == "9.7p1" and "9.7p1" in result["answer"]
    assert result["verdict"] == "insufficient_evidence" and result["citations"] == []
    llm.generate.assert_not_called()


def test_ask_reads_authenticated_collector_endpoint(device_api, monkeypatch):
    client, llm, observe, settings = device_api
    store = observe()
    with TestClient(create_app(store.directory, store.registry, token_digest("test-reader"))) as collector:
        def get_snapshot(url, **kwargs):
            assert url == "https://collector.example.test/v1/snapshot"
            assert kwargs["allow_redirects"] is False and kwargs["verify"] is True
            return collector.get("/v1/snapshot", headers=kwargs["headers"])

        monkeypatch.setattr("rag.inventory.requests.get", get_snapshot)
        configured = replace(settings, collector_snapshot_file=None, collector_url="https://collector.example.test",
                             collector_read_token="test-reader")
        monkeypatch.setitem(app.dependency_overrides, get_rag, lambda: RAG(configured, llm=llm))
        result = client.post("/ask", json={"question": QUESTION, "device_id": "ssh-a"}).json()
    assert result["device"]["version"] == "9.7p1"
    assert "test-reader" not in llm.generate.call_args.args[1]


def test_ask_reads_updated_mock_inventory_without_restarting(device_api, monkeypatch, tmp_path):
    client, llm, _, settings = device_api
    fixture_file = tmp_path / "mock.json"
    observations = [{
        "device_id": "SSH-A",
        "boot_id": "mock-boot",
        "management_ip": "192.0.2.10",
        "collection_status": "collected",
        "os": {},
        "software": [{"product_id": "openssh", "component": "sshd", "version": "9.7p1", "running": True}],
    }]
    fixture_file.write_text(json.dumps(observations), encoding="utf-8")
    configured = replace(settings, collector_snapshot_file=None, collector_url="https://mock.example.test",
                         collector_read_token="test-reader")
    rag = RAG(configured, llm=llm)
    monkeypatch.setitem(app.dependency_overrides, get_rag, lambda: rag)

    with TestClient(create_mock_app(fixture_file, "test-reader")) as collector:
        assert collector.get("/v1/snapshot").status_code == 401

        def get_snapshot(url, **kwargs):
            assert url == "https://mock.example.test/v1/snapshot"
            return collector.get("/v1/snapshot", headers=kwargs["headers"])

        monkeypatch.setattr("rag.inventory.requests.get", get_snapshot)
        before = client.post("/ask", json={"question": QUESTION}).json()
        assert before["inventory_status"] == "ready"
        assert before["device"]["version"] == "9.7p1"
        assert before["citations"][0]["url"] == SOURCE

        observations[0]["software"][0]["version"] = "9.8p1"
        fixture_file.write_text(json.dumps(observations), encoding="utf-8")
        after = client.post("/ask", json={"question": QUESTION}).json()
        assert after["inventory_status"] == "ready"
        assert after["device"]["version"] == "9.8p1"
        assert all(match["status"] != "affected" for match in after["matches"])
        assert llm.generate.call_count == 1


def test_inventory_does_not_override_multiple_products(device_api):
    client, llm, observe, _ = device_api
    observe()
    result = client.post("/ask", json={
        "question": "Which CVEs affect OpenSSH 9.7p1 and nginx 1.24.0 on SSH-A?"
    }).json()
    assert result["status"] == "clarification_needed"
    assert result["routing_reason"] == "multiple_targets"
    assert result["citations"] == []
    llm.generate.assert_not_called()

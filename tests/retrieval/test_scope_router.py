import json
from unittest.mock import Mock

from fastapi.testclient import TestClient
import pytest

from api.main import app, get_rag
from config.settings import Settings
from rag.generation.client import LLMClient
from rag.generation.pipeline import RAG


@pytest.mark.parametrize("model", ["", "test-model"])
@pytest.mark.parametrize("question", [
    "OpenSSH có những lỗ hổng nào?", "Which CVEs affect OpenSSH?",
    "Which unpublished vulnerabilities affect OpenSSH 9.7p1?",
    "What CVEs affect UnknownProduct version 5.2?", "OpenSSH có CVE nào theo CVSS 3.1?",
])
def test_no_retrieval_without_a_supported_release_even_if_model_says_version(monkeypatch, model, question):
    monkeypatch.setattr(LLMClient, "_request_json", Mock(return_value={"message": {"content": '{"action":"version"}'}}))
    retriever, llm = Mock(), Mock()
    rag = RAG(Settings(rag_scope_model=model, collector_url="", collector_snapshot_file=None), retriever, llm)
    answer = rag.ask(question)
    assert answer["status"] == "out_of_scope"
    assert answer["citations"] == answer["affected_cves"] == []
    retriever.search.assert_not_called()
    llm.generate.assert_not_called()


def test_intent_prompt_modes_are_measured_against_runtime_labels():
    from evaluation.benchmarks.scope_model_comparison import evaluate_intent
    from rag.generation.scope import ScopeRouter

    client = Mock()
    client.generate_ollama_json.return_value = '{"action":"out_of_scope"}'
    router = ScopeRouter(client, "test-model")
    rows = [{"sample_id": "1", "input_question": "Which CVEs affect nginx?",
             "input_collector_snapshot": '{"schema_version":1,"devices":[],"snapshots":[]}',
             "output_json": '{"intent":"unknown","reason":"missing_version"}'}]
    for few_shot in (False, True):
        result = evaluate_intent(router, rows, few_shot=few_shot)
        assert result["action_accuracy"] == 1
        assert ("Examples:" in client.generate_ollama_json.call_args.args[0]) == few_shot


@pytest.mark.parametrize(("model_answer", "status", "reason"), [
    ('{"action":"out_of_scope"}', "out_of_scope", "out_of_scope"),
    ('{"action":"clarify"}', "clarification_needed", "unclear_intent"),
    ('{"action":"multiple"}', "clarification_needed", "ambiguous_target"),
    ('{"action":"bad_value"}', "clarification_needed", "unclear_intent"),
])
def test_early_scope_decisions_skip_retrieval(model_answer, status, reason, monkeypatch):
    router_call = Mock(return_value={"message": {"content": model_answer}})
    monkeypatch.setattr(LLMClient, "_request_json", router_call)
    retriever = Mock()
    answer_model = Mock()
    rag = RAG(Settings(rag_scope_model="qwen3.5:2b", collector_url="", collector_snapshot_file=None),
              retriever=retriever, llm=answer_model)
    monkeypatch.setitem(app.dependency_overrides, get_rag, lambda: rag)

    with TestClient(app) as client:
        response = client.post("/ask", json={"question": "A routing test question"})

    assert response.status_code == 200
    assert response.json()["status"] == status
    assert response.json()["routing_reason"] == reason
    retriever.search.assert_not_called()
    retriever.search_parsed.assert_not_called()
    answer_model.generate.assert_not_called()
    request = router_call.call_args.kwargs["json"]
    assert request["model"] == "qwen3.5:2b" and request["think"] is False
    assert request["format"]["title"] == "IntentDecision"


def test_device_scope_hands_validated_inventory_to_device_lookup(monkeypatch, tmp_path):
    inventory_file = tmp_path / "inventory.json"
    inventory_file.write_text(json.dumps({
        "schema_version": 1,
        "devices": [{"device_id": "WEB", "product_id": "nginx", "status": "ready", "snapshot_id": "observed"}],
        "snapshots": [{"device_id": "WEB", "snapshot_id": "observed", "collected_at": "2026-01-01T00:00:00Z",
                       "boot_id": "internal-boot", "management_ip": "192.0.2.1", "collection_status": "collected",
                       "os": {}, "network": {"aliases": ["front-end"], "groups": ["lab"]},
                       "software": [{"product_id": "nginx", "version": "1.24.0", "component": "nginx"}]}],
    }), encoding="utf-8")
    response = {"message": {"content": '{"action":"device"}'}}
    router_call = Mock(return_value=response)
    monkeypatch.setattr(LLMClient, "_request_json", router_call)
    rag = RAG(Settings(rag_scope_model="qwen3.5:2b", collector_url="", collector_snapshot_file=inventory_file),
              retriever=Mock(), llm=Mock())
    device_ask = Mock(return_value={"status": "answered"})
    monkeypatch.setattr(rag, "_ask_device", device_ask)

    assert rag.ask("Which published CVEs affect front-end?")["status"] == "answered"
    assert device_ask.call_args.kwargs["device_id"] == "WEB"
    assert device_ask.call_args.kwargs["inventory"].snapshots[0].management_ip == "192.0.2.1"
    payload = router_call.call_args.kwargs["json"]["messages"][1]["content"]
    assert "WEB" in payload and "192.0.2.1" not in payload and "internal-boot" not in payload
    assert "nginx" in payload and "lab" in payload and "1.24.0" not in payload


@pytest.mark.parametrize("provider", ["ollama", "groq"])
def test_shared_router_reuses_selected_client_and_validates_json(provider):
    settings = Settings(llm_provider="ollama", ollama_model="one-model", rag_scope_model="shared",
                        collector_url="", collector_snapshot_file=None)
    client = Mock(settings=settings)
    client.model_name.return_value = "one-model"
    client.generate.return_value = client.generate_ollama_json.return_value = '{"action":"wrong"}'
    rag = RAG(settings, retriever=Mock(), llm=client)
    response = rag.ask("Which CVEs affect OpenSSH 9.8p1?", provider=provider)
    assert response["status"] == "clarification_needed"
    rag.retriever.search.assert_not_called()
    if provider == "ollama":
        assert client.generate_ollama_json.call_args.args[2] == "one-model"
        client.generate.assert_not_called()
    else:
        assert client.generate.call_args.args[2] == "groq"
        client.generate_ollama_json.assert_not_called()

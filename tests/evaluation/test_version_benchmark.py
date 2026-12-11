from dataclasses import replace
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from qdrant_client import QdrantClient

from api.main import app, get_chatbot
from config.settings import Settings
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.product_kb import process_product_snapshot
from data_pipeline.schemas import VersionRule
from data_pipeline.versioning import MatchStatus, VersionMatcher, rule_matches
from evaluation.qa_rubric import read_answers
from rag.generation.chatbot import RAGChatbot
from rag.retrieval.retriever import Retriever


CATALOG = Path("config/products.version-gold.json")
KB = Path("data/reference/nvd/product-kb/2026-12-11")
GOLD = Path("data/reference/nvd/version-gold/2026-12-11")


@pytest.fixture(scope="module")
def product_settings(tmp_path_factory):
    settings = Settings(product_config_file=CATALOG, processed_data_dir=tmp_path_factory.mktemp("product-kb"),
                        embedding_provider="local", embedding_model="fixture")
    process_product_snapshot(KB, settings)
    return settings


class Encoder:
    def encode(self, question, normalize_embeddings=True):
        return Vector()


class Vector:
    def tolist(self):
        return [1.0, 0.0]


@pytest.fixture
def indexed_kb(product_settings, monkeypatch):
    monkeypatch.setattr("data_pipeline.index._encode_local", lambda texts, settings: ([[1.0, 0.0]] * len(texts), 2))
    with closing(QdrantClient(":memory:")) as store:
        prepared = prepare_index_input(product_settings.chunks_data_dir, product_settings)
        push_index_input(prepared, product_settings, client=store)
        yield store


def test_snapshot_builder_rejects_gold_as_knowledge_base(product_settings):
    with pytest.raises(ValueError, match="product-only"):
        process_product_snapshot(GOLD, product_settings)
    records = Retriever(product_settings).records
    assert sum(product == "openssh" for product, _ in records) > 100
    assert sum(product == "bind" for product, _ in records) > 40
    assert not any(rule.literal_exact for record in records.values() for rule in record.applicability)


def test_vector_cutoff_and_missing_cpe_candidates_use_distinct_cves(product_settings, indexed_kb):
    settings = replace(product_settings, rag_retrieval_mode="vector_only")
    engine = Retriever(settings, client=indexed_kb, embedding_model=Encoder())
    results = engine.search("Which CVEs affect OpenSSH 9.8p1?", top_k=8).results
    assert len({item.vulnerability_id for item in results}) == len(results) == 8
    settings = replace(settings, rag_retrieval_mode="hybrid_cpe")
    engine = Retriever(settings, client=indexed_kb, embedding_model=Encoder())
    bundle = engine.search("Which CVEs affect OpenSSH 9.8p1?", top_k=1)
    assert len(bundle.results) == len(bundle.unverified_candidates) == 1
    assert bundle.results[0].vulnerability_id != bundle.unverified_candidates[0].vulnerability_id
    assert engine.records[("openssh", bundle.unverified_candidates[0].vulnerability_id)].nvd_configurations_present is False


def test_ask_and_chat_keep_full_answer_under_prompt_and_retrieval_limits(product_settings, indexed_kb, monkeypatch):
    settings = replace(product_settings, rag_retrieval_mode="hybrid_structured", context_max_chars=70)
    engine = Retriever(settings, client=indexed_kb, embedding_model=Encoder())
    chatbot = RAGChatbot(settings, retriever=engine, summarize_structured=False)
    question = "Which CVEs affect nginx 1.24.0?"
    direct = chatbot.ask(question, top_k=1)
    assert len(direct["ranked_retrieved_cves"]) == len(direct["affected_cves"]) == len(direct["citations"]) == 30
    assert direct["context_truncated"] and len(direct["prompt_cves"]) < 30
    assert set(direct["affected_cves"]) == {citation["vulnerability_id"] for citation in direct["citations"]}
    assert all(cve in direct["answer"] for cve in direct["affected_cves"])
    monkeypatch.setitem(app.dependency_overrides, get_chatbot, lambda: chatbot)
    response = TestClient(app).post("/chat", json={"question": question, "top_k": 1})
    assert response.status_code == 200
    assert response.json()["affected_cves"] == direct["affected_cves"]
    assert response.json()["citations"] == direct["citations"]


def test_expanded_nginx_version_cpe_alias_has_confirmed_records(product_settings):
    settings = replace(product_settings, rag_retrieval_mode="hybrid_structured")
    engine = Retriever(settings)
    query = engine.parse("List applicable CVEs for nginx 1.26.3.")
    matches = {
        decision.vulnerability_id for decision in engine._structured_decisions(query)
        if decision.status is MatchStatus.AFFECTED
    }
    expanded = GOLD.with_name("2026-12-11-expanded")
    gold = next(row["must_include"] for row in read_answers(expanded / "answers.csv")
                if row["case_id"] == "nginx-1.26.3-list_by_version")
    assert len(gold) == 29
    assert set(gold) == matches


def test_openssh_split_update_and_ranged_boundaries(product_settings):
    rule = VersionRule(source_id="nvd", authority="nvd", status="affected", exact_versions=("9.8",), cpe_update="p1")
    assert rule_matches(rule, "9.8p1")
    assert not rule_matches(rule, "9.8")
    assert not rule_matches(rule, "9.8p2")
    bounded = rule.model_copy(update={"exact_versions": (), "cpe_update": "*", "version_end_excluding": "9.8p2"})
    assert rule_matches(bounded, "9.8p1")
    assert not rule_matches(bounded, "9.8p2")
    matcher = VersionMatcher()
    records = Retriever(product_settings).records
    assert sum(matcher.evaluate_record(record, "9.8p1").status is MatchStatus.AFFECTED
               for (product, _), record in records.items() if product == "openssh") == 30

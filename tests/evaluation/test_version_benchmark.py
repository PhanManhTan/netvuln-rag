from dataclasses import replace
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from qdrant_client import QdrantClient

from api.main import app, get_rag
from config.products import ProductProfile
from config.settings import Settings
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.nvd import NVDAdapter
from data_pipeline.product_kb import process_product_snapshot
from data_pipeline.schemas import VersionRule
from data_pipeline.versioning import MatchStatus, VersionMatcher, rule_matches
from evaluation.qa_rubric import read_answers
from rag.generation.pipeline import RAG
from rag.retrieval.retriever import Retriever


CATALOG = Path("src/config/products.json")
KB = Path("data/reference/nvd/product-kb/2026-12-11")
GOLD = Path("data/reference/nvd/version-gold/2026-12-11")


@pytest.fixture(scope="module")
def product_settings(tmp_path_factory):
    settings = Settings(product_config_file=CATALOG, processed_data_dir=tmp_path_factory.mktemp("product-kb"),
                        embedding_provider="local", embedding_model="fixture", rag_reranker="none")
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


def test_missing_cpe_candidates_are_screened_using_nvd_reported_ranges(product_settings, indexed_kb):
    settings = replace(product_settings, rag_retrieval_mode="hybrid_structured")
    engine = Retriever(settings, client=indexed_kb, embedding_model=Encoder())
    bundle = engine.search("Which CVEs affect BIND 9.18.19?", top_k=50)
    returned = {item.vulnerability_id for item in bundle.unverified_candidates}
    total = sum(record.nvd_configurations_present is False for (product, _), record in engine.records.items()
                if product == "bind")
    verified = {cve for row in read_answers(GOLD / "answers.csv") if row["case_id"] == "bind-9.18.19-list_by_version"
                for cve, reason in row["extra_cve_reasons"].items() if reason == "verified_missing_cpe"}
    assert len(verified) == 4
    assert verified <= returned
    assert len(returned) < total
    assert "CVE-2025-40775" not in returned  # Only newer branches in the version declaration.
    assert "CVE-2025-13878" not in returned  # Its 9.18 range starts after the requested release.
    assert returned.isdisjoint(item.vulnerability_id for item in bundle.results)


def test_ask_and_chat_keep_full_answer_under_prompt_and_retrieval_limits(product_settings, indexed_kb, monkeypatch):
    settings = replace(product_settings, rag_retrieval_mode="hybrid_structured", context_max_chars=70)
    engine = Retriever(settings, client=indexed_kb, embedding_model=Encoder())
    rag = RAG(settings, retriever=engine, summarize_structured=False)
    question = "Which CVEs affect nginx 1.24.0?"
    direct = rag.ask(question, top_k=1)
    assert len(direct["ranked_retrieved_cves"]) == len(direct["affected_cves"]) == len(direct["citations"]) == 30
    assert direct["context_truncated"] and len(direct["prompt_cves"]) < 30
    assert set(direct["affected_cves"]) == {citation["vulnerability_id"] for citation in direct["citations"]}
    assert all(cve in direct["answer"] for cve in direct["affected_cves"])
    monkeypatch.setitem(app.dependency_overrides, get_rag, lambda: rag)
    response = TestClient(app).post("/ask", json={"question": question, "top_k": 1})
    assert response.status_code == 200
    assert response.json()["affected_cves"] == direct["affected_cves"]
    assert response.json()["citations"] == direct["citations"]


@pytest.mark.parametrize("mode", ["default", "vector_only", "hybrid_cpe", "hybrid_structured"])
def test_ask_clarifies_unresolved_filters_before_search_or_generation(mode, monkeypatch):
    settings = Settings(product_config_file=CATALOG, rag_retrieval_mode=mode)
    retriever = Retriever(settings)
    dense = Mock(side_effect=AssertionError("unexpected dense retrieval"))
    decisions = Mock(side_effect=AssertionError("unexpected version matching"))
    monkeypatch.setattr(retriever, "_dense_search", dense)
    monkeypatch.setattr(retriever, "_structured_decisions", decisions)
    llm = Mock()
    rag = RAG(settings, retriever=retriever, llm=llm)
    question = "Liệt kê CVE theo năm và mức độ nghiêm trọng cho nginx 1.24.0."
    response = rag.ask(question)
    assert response["status"] == "clarification_needed"
    assert response["clarification_fields"] == ["published_year", "severity"]
    assert "Bạn muốn lọc theo năm công bố nào?" in response["answer"]
    assert response["ranked_retrieved_cves"] == response["affected_cves"] == response["citations"] == []
    dense.assert_not_called()
    decisions.assert_not_called()
    llm.generate.assert_not_called()
    monkeypatch.setitem(app.dependency_overrides, get_rag, lambda: rag)
    api_response = TestClient(app).post("/ask", json={"question": question})
    assert api_response.status_code == 200
    assert api_response.json()["clarification_fields"] == response["clarification_fields"]


def test_vietnamese_filters_and_structured_answer_match_frozen_gold(product_settings, indexed_kb):
    settings = replace(product_settings, rag_retrieval_mode="hybrid_structured")
    retriever = Retriever(settings, client=indexed_kb, embedding_model=Encoder())
    rag = RAG(settings, retriever=retriever, summarize_structured=False)
    result = rag.ask("CVE có mức độ nghiêm trọng cao công bố trong năm 2026 của nginx 1.24.0 theo CVSS 3.1?")
    relevant = {
        row["case_id"].rsplit("-", 1)[-1]: set(row["must_include"])
        for row in read_answers(GOLD / "answers.csv") if row["case_id"].startswith("nginx-1.24.0-")
    }
    assert result["status"] == "answered"
    assert set(result["affected_cves"]) == relevant["list_by_year"] & relevant["list_by_severity"]
    assert "CVE khớp với nginx 1.24.0" in result["answer"]
    assert "cấu hình và bản vá" in result["answer"]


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
    for boundary in ("9.8", "9.8p1"):
        assert not rule_matches(bounded.model_copy(update={"version_end_excluding": boundary}), "9.8p1")
    matcher = VersionMatcher()
    records = Retriever(product_settings).records
    assert sum(matcher.evaluate_record(record, "9.8p1").status is MatchStatus.AFFECTED
               for (product, _), record in records.items() if product == "openssh") == 30


def test_portable_version_scheme_can_be_enabled_by_another_profile(product_settings):
    profile = ProductProfile(product_id="example_ssh", vendor="example", product="ssh",
                             display_name="Example SSH", cpe="cpe:2.3:a:example:ssh:*:*:*:*:*:*:*:*",
                             version_scheme="openssh_portable")
    adapter = NVDAdapter(product_settings, profile)
    match = {"vulnerable": True, "criteria": "cpe:2.3:a:example:ssh:9.8:p1:*:*:*:*:*:*"}
    record = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [match]}]}]}
    rules, _ = adapter._configuration_rules(record)
    assert len(rules) == 1
    assert rule_matches(rules[0], "9.8p1")
    assert not rule_matches(rules[0], "9.8p2")


def test_version_match_with_and_environment_is_left_for_review(product_settings):
    adapter = NVDAdapter(product_settings, Retriever(product_settings).catalog.by_id("openssh"))
    raw = {
        "id": "CVE-2026-0001",
        "configurations": [{"operator": "AND", "nodes": [
            {"operator": "OR", "cpeMatch": [{"vulnerable": True,
             "criteria": "cpe:2.3:a:openbsd:openssh:9.8:p1:*:*:*:*:*:*"}]},
            {"operator": "OR", "cpeMatch": [{"vulnerable": False,
             "criteria": "cpe:2.3:o:example:platform:*:*:*:*:*:*:*:*"}]},
        ]}],
    }
    record = adapter._normalize(raw)
    assert record.nvd_configurations_present is True
    assert record.nvd_candidate_ranges == ()
    assert VersionMatcher().evaluate_record(record, "9.8p1").status is MatchStatus.UNKNOWN


def test_rrf_prioritizes_without_dropping_confirmed_records(product_settings, indexed_kb, monkeypatch):
    settings = replace(product_settings, rag_retrieval_mode="hybrid_structured")
    engine = Retriever(settings, client=indexed_kb, embedding_model=Encoder(), rank_structured=True)
    query = "Which vulnerabilities affect nginx release 1.24.0?"
    expected = engine.search(query, top_k=1)
    last = expected.results[-1]
    promoted = replace(last, source_url="https://invalid.example/untrusted")
    ranking = Mock(return_value=[promoted])
    monkeypatch.setattr(engine, "_hybrid_search", ranking)
    actual = engine.search(query, top_k=1)
    ranking.assert_called_once()
    assert actual.results[0].vulnerability_id == last.vulnerability_id
    assert len(actual.results) == 30
    assert {r.vulnerability_id: r.source_url for r in actual.results} == {
        r.vulnerability_id: r.source_url for r in expected.results
    }


@pytest.mark.parametrize("scope_model", ["", "shared"])
def test_ranking_is_independent_of_router_and_preserves_sources(product_settings, indexed_kb, monkeypatch, scope_model):
    settings = replace(product_settings, rag_scope_model=scope_model, rag_reranker="cross_encoder",
                       rag_retrieval_mode="hybrid_structured")
    engine = RAG(settings, llm=Mock()).retriever
    engine._client = indexed_kb
    engine._embedding_model = Encoder()
    question = "Which vulnerabilities affect nginx 1.24.0?"
    before = Retriever(product_settings, client=indexed_kb, embedding_model=Encoder()).search(question, top_k=1)
    ranker = Mock()
    ranker.predict.return_value = list(range(len(before.results)))
    monkeypatch.setattr("rag.retrieval.retriever._cross_encoder", lambda *_: ranker)
    after = engine.search(question, top_k=1)
    ranker.predict.assert_called_once_with([(question, hit.text) for hit in before.results], show_progress_bar=False)
    assert [r.vulnerability_id for r in after.results] == [m.vulnerability_id for m in after.version_matches]
    assert [(r.vulnerability_id, r.source_url) for r in after.results] == [
        (r.vulnerability_id, r.source_url) for r in reversed(before.results)
    ]
    assert after.results[0].payload["pre_rerank_position"] == len(before.results)

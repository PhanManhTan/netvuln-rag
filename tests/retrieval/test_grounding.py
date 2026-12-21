import json
from unittest.mock import Mock

import pytest

from config.settings import Settings
from data_pipeline.versioning import MatchStatus, VersionDecision
from rag.generation.answers import VERSION_LIST_ANSWER_INSTRUCTION
from rag.generation.pipeline import RAG
from rag.retrieval.models import ParsedQuery, QueryIntent, SearchBundle, SearchResult
from rag.retrieval.retriever import Retriever


@pytest.mark.parametrize(
    ("answer", "status", "citations"),
    [
        ("CVE‑2024‑0001 is affected 【 S1 】.", "answered", ["S1"]),
        ("CVE-2024-0002 [S2], CVE-2024-0001 [S1]", "answered", ["S1", "S2"]),
        ("CVE-2024-0001 [S2], CVE-2024-0002 [S1]", "insufficient_evidence", []),
        ("CVE-2024-0001 [S1] [S2]", "insufficient_evidence", []),
        ("CVE-2024-0001 [S1] and CVE-2024-0001", "insufficient_evidence", []),
        ("CVE-2024-0001\n[S1]", "insufficient_evidence", []),
        ("CVE-2024-0001 [S1] https://example.test/second CVE-2024-0002 [S2]", "insufficient_evidence", []),
        ("CVE-2024-0001 is affected.", "insufficient_evidence", []),
        ("CVE-2024-0001 is affected [S2].", "insufficient_evidence", []),
        ("CVE-2024-0001 [S2]\nCVE-2024-0002 [S1]", "insufficient_evidence", []),
        ("CVE-2024-0001 [S1] https://unknown.example/source", "insufficient_evidence", []),
        ("CVE-2024-0001 and CVE-2024-0002 are affected [S1].", "insufficient_evidence", []),
        ("CVE‑2024‑9999 is affected [S1].", "insufficient_evidence", []),
        ("CVE-2024-0001 is affected [S3].", "insufficient_evidence", []),
    ],
)
def test_rag_validates_cve_mentions_and_reports_only_cited_sources(answer, status, citations, monkeypatch) -> None:
    settings = Settings()
    retriever = Retriever(settings)
    bundle = SearchBundle(
        query=ParsedQuery("What vulnerabilities affect OpenSSH?", QueryIntent.SEMANTIC),
        results=[
            SearchResult("first", 1, "CVE-2024-0001", "overview", "First", "https://example.test/first"),
            SearchResult("second", 1, "CVE-2024-0002", "overview", "Second", "https://example.test/second"),
        ],
        version_matches=[],
    )
    monkeypatch.setattr(retriever, "search", Mock(return_value=bundle))
    llm = Mock()
    llm.generate.return_value = answer

    result = RAG(settings, retriever, llm).answer_search(bundle)

    assert result["status"] == status
    assert [item["source_id"] for item in result["citations"]] == citations
    assert result["retrieved_evidence_cves"] == ["CVE-2024-0001", "CVE-2024-0002"]
    assert "Cite supporting evidence by default" in llm.generate.call_args.args[0]
    assert VERSION_LIST_ANSWER_INSTRUCTION not in llm.generate.call_args.args[0]


def test_version_inventory_uses_compact_cited_list_instructions():
    settings = Settings(rag_retrieval_mode="hybrid_cpe")
    retriever = Retriever(settings)
    query = ParsedQuery("Which CVEs affect OpenSSH 9.7p1?", QueryIntent.VERSION_INVENTORY)
    retriever.search = Mock(return_value=SearchBundle(
        query=query,
        results=[SearchResult("chunk", 1, "CVE-2024-6387", "applicability", "Affected", "https://example.test/advisory")],
        version_matches=[VersionDecision("CVE-2024-6387", "9.7p1", MatchStatus.AFFECTED, "NVD membership")],
    ))
    llm = Mock()
    llm.generate.return_value = json.dumps({
        "verdict": "affected", "answer": "CVE-2024-6387 [S1]",
        "asserted_cves": ["CVE-2024-6387"], "affected_cves": ["CVE-2024-6387"],
    })

    result = RAG(settings, retriever, llm).ask(query.original)

    assert result["affected_cves"] == ["CVE-2024-6387"]
    assert [item["source_id"] for item in result["citations"]] == ["S1"]
    assert VERSION_LIST_ANSWER_INSTRUCTION in llm.generate.call_args.args[0]


@pytest.mark.parametrize(
    ("raw", "expected", "verdict", "error"),
    [
        ('{"affected_sources":["S2","S1","S2"]}', ["CVE-2024-0002", "CVE-2024-0001"], "affected", None),
        ('{"affected_sources":[]}', [], "insufficient_evidence", None),
        ('{"affected_sources":["S3"]}', None, None, "invalid_affected_sources"),
        ('{"affected_sources":[],"extra":true}', None, None, "invalid_affected_sources"),
        ('{"affected_sources":["S1"', None, None, "invalid_structured_answer"),
    ],
)
def test_version_list_source_selection_validates_and_renders_grounded_results(raw, expected, verdict, error):
    llm = Mock()
    llm.generate.return_value = raw
    rag = RAG(Settings(), retriever=Mock(), llm=llm, compact_version_list=True)
    sources = [
        {"source_id": "S1", "vulnerability_id": "CVE-2024-0001", "url": "https://example.test/first"},
        {"source_id": "S2", "vulnerability_id": "CVE-2024-0002", "url": "https://example.test/second"},
    ]

    result = rag.answer_with_evidence("Which CVEs apply?", "Evidence", sources, version_inventory=True)

    assert result["raw_answer"] == raw
    assert result["affected_cves"] == expected
    assert result["verdict"] == verdict
    assert result.get("output_error") == error
    assert result["status"] == ("error" if error else "answered")
    assert result["citations"] == (sources if expected else [])
    if expected:
        assert result["answer"].startswith("- CVE-2024-0002 [S2]\n- CVE-2024-0001 [S1]")
    assert '"affected_sources"' in llm.generate.call_args.args[0]


def test_ask_uses_configured_context_budget_unless_overridden():
    settings = Settings(context_max_chars=80)
    retriever = Retriever(settings)
    retriever.search = Mock(return_value=SearchBundle(
        query=ParsedQuery("What is CVE-2024-0001?", QueryIntent.VULNERABILITY_DETAIL),
        results=[SearchResult("chunk", 1, "CVE-2024-0001", "overview", "x" * 100, "https://example.test/advisory")],
        version_matches=[],
    ))
    llm = Mock()
    llm.generate.return_value = "CVE-2024-0001 is described in the advisory [S1]."
    rag = RAG(settings, retriever, llm)

    assert rag.ask("What is CVE-2024-0001?")["status"] == "insufficient_evidence"
    llm.generate.assert_not_called()
    assert rag.ask("What is CVE-2024-0001?", max_context_chars=200)["status"] == "answered"
    llm.generate.assert_called_once()


def test_structured_verdict_survives_negative_recommendation():
    llm = Mock()
    llm.generate.return_value = json.dumps({
        "verdict": "affected",
        "answer": "CVE-2024-6387 bị ảnh hưởng. Hãy nâng cấp sang phiên bản không bị ảnh hưởng [S1].",
        "asserted_cves": ["CVE-2024-6387"],
    })
    rag = RAG(Settings(), retriever=Mock(), llm=llm)
    response = rag.answer_with_evidence("Có ảnh hưởng không?", "Evidence", [
        {"source_id": "S1", "vulnerability_id": "CVE-2024-6387", "url": "https://example.test/advisory"},
    ])
    assert response["status"] == "answered" and response["verdict"] == "affected"
    assert response["asserted_cves"] == ["CVE-2024-6387"]
    assert response["answer_format"] == "structured"
    assert '"asserted_cves"' in llm.generate.call_args.args[0]
    assert response["raw_answer"] == llm.generate.return_value


def test_filtered_model_assertions_are_preserved_for_audit():
    llm = Mock()
    llm.generate.return_value = json.dumps({
        "verdict": "affected", "answer": "CVE-2024-9999 is affected [S1].",
        "asserted_cves": ["CVE-2024-9999"],
    })
    rag = RAG(Settings(), retriever=Mock(), llm=llm)
    response = rag.answer_with_evidence("Question", "Evidence", [
        {"source_id": "S1", "vulnerability_id": "CVE-2024-6387", "url": "https://example.test/advisory"},
    ])
    assert response["status"] == "insufficient_evidence"
    assert response["asserted_cves"] == []
    assert response["model_asserted_cves"] == response["rejected_cves"] == ["CVE-2024-9999"]
    assert response["model_verdict"] == "affected"
    assert response["output_error"] == "unsupported_identifier_or_citation"
    assert response["raw_answer"] == llm.generate.return_value


def test_invalid_model_json_is_an_error_not_a_valid_abstention():
    llm = Mock()
    llm.generate.return_value = '{"verdict": "affected",'
    rag = RAG(Settings(), retriever=Mock(), llm=llm)
    response = rag.answer_with_evidence("Question", "Evidence", [
        {"source_id": "S1", "vulnerability_id": "CVE-2024-6387", "url": "https://example.test/advisory"},
    ])
    assert response["status"] == "error"
    assert response["output_error"] == "invalid_structured_answer"


def test_structured_answer_cannot_reverse_version_decision():
    llm = Mock()
    llm.generate.return_value = json.dumps({
        "verdict": "not_affected", "answer": "CVE-2024-6387 is not affected [S1].",
        "asserted_cves": ["CVE-2024-6387"],
    })
    retriever = Retriever(Settings())
    bundle = SearchBundle(
        query=ParsedQuery("OpenSSH 9.7p1 CVE-2024-6387?", QueryIntent.VULNERABILITY_CHECK),
        results=[SearchResult("chunk", 1, "CVE-2024-6387", "applicability", "Affected", "https://example.test/advisory")],
        version_matches=[VersionDecision("CVE-2024-6387", "9.7p1", MatchStatus.AFFECTED, "NVD membership")],
    )
    retriever.search = Mock(return_value=bundle)
    rag = RAG(Settings(), retriever=retriever, llm=llm)
    response = rag.ask(bundle.query.original)
    assert response["status"] == response["verdict"] == "insufficient_evidence"
    assert response["model_verdict"] == "not_affected"
    assert response["output_error"] == "version_verdict_conflict"
    assert response["citations"] == []
    assert rag.answer_search(bundle) == response
    retriever.search.assert_called_once()

"""Regression cases for bilingual routing and version summaries."""
from pathlib import Path
from unittest.mock import Mock

import pytest

from config.settings import Settings
from rag.generation.pipeline import RAG
from rag.retrieval.parser import parse_query


@pytest.mark.parametrize(("text", "expected"), [
    ("Which vulnerabilities affect nginx release 1.24.0?", "1.24.0"),
    ("Which CVEs affect OpenSSH release 9.8p1?", "9.8p1"),
    ("List nginx vulnerabilities under CVSS version 3.1", None),
])
def test_release_wording(text, expected):
    assert parse_query(text).version == expected


@pytest.mark.parametrize(("text", "expected"), [
    ("Show the 2025 disclosed CVEs.", "2025"),
    ("List 2026 published advisories.", "2026"),
    ("When was CVE-2023-2026 published?", None),
])
def test_year_in_front_of_publication_term(text, expected):
    assert parse_query(text).published_year == expected


def make_rag(action):
    retriever = Mock()
    rag = RAG(Settings(rag_scope_model="test", collector_url="", collector_snapshot_file=None,
                       product_config_file=Path("src/config/products.json")),
              retriever=retriever, llm=Mock())
    rag.scope_router.decide = Mock(return_value=action)
    rag.answer_search = Mock(return_value={"status": "answered"})
    return rag


@pytest.mark.parametrize(("text","status"), [
    ("Does CVE-2024-24989 cover nginx?", "out_of_scope"),
    ("Scan nginx 1.24.0 for published vulnerabilities", "out_of_scope"),
    ("Which CVEs affect host COBALT?", "clarification_needed"),
    ("List the CVEs on any of our registered servers", "clarification_needed"),
    ("What advisories affect nginx 1.24.0 since yesterday?", "clarification_needed"),
])
def test_model_cannot_bypass_scope(text, status):
    rag = make_rag("version")
    assert rag.ask(text)["status"] == status
    rag.retriever.search.assert_not_called()
    rag.retriever.search_parsed.assert_not_called()


def test_explicit_release_can_correct_model_abstention():
    rag = make_rag("clarify")
    text = "What vulnerabilities affect nginx release 1.24.0?"
    assert rag.ask(text)["status"] == "answered"
    rag.retriever.search.assert_called_once_with(text, None)


@pytest.mark.parametrize("summary", [
    "All devices are safe.", "There are 3 matches.", "A critical issue is present.",
    "The host is patched.", "CVE-2026-1234 is present.", '{"verdict":"affected"}',
])
def test_invalid_summary_cannot_replace_verified_list(summary):
    rag = make_rag("version")
    rag.llm.generate.return_value = summary
    response = {"answer": "Verified list", "citations": [{"source_id": "S1"}]}
    rag._summarize_inventory("List advisories.", "CVE-2026-4444 | HIGH | 2026-01-01", response, None, "en")
    assert response == {"answer": "Verified list", "citations": [{"source_id": "S1"}],
                        "summary_status": "invalid_summary"}


@pytest.mark.parametrize("action", [None, "version", "device", "multiple"])
@pytest.mark.parametrize("question", [
    "Which CVEs affect OpenSSH 9.8p1 and nginx 1.24.0?",
    "Which advisories cover BIND 9.18.19 and 9.18.22?",
    "Compare OpenSSH versions 9.7p1 vs. 9.8p1 for published CVEs.",
])
def test_multiple_releases_never_search_just_the_first(question, action):
    rag = make_rag(action)
    if action is None:
        rag.scope_router = None
    result = rag.ask(question)
    assert result["status"] == "clarification_needed"
    assert result["routing_reason"] == "multiple_targets"
    rag.retriever.search.assert_not_called()
    rag.retriever.search_parsed.assert_not_called()


def test_one_release_with_alias_and_cvss_is_unambiguous():
    rag = make_rag("version")
    question = "Which CVEs affect BIND 9.18.19 (BIND9) with CVSS version 3.1?"
    assert rag.ask(question)["status"] == "answered"
    rag.retriever.search.assert_called_once_with(question, None)


@pytest.mark.parametrize(("question", "status"), [
    ("BIND có lỗ hổng nào?", "out_of_scope"),
    ("Quét OpenSSH 9.8p1 để tìm lỗ hổng", "out_of_scope"),
    ("CVE nào ảnh hưởng đến tất cả máy chủ?", "clarification_needed"),
    ("Có CVE nào mới cho nginx 1.24.0 hôm qua?", "clarification_needed"),
    ("CVE nào ảnh hưởng OpenSSH 9.8p1 và BIND 9.18.19?", "clarification_needed"),
])
def test_vietnamese_gates_keep_the_language(question, status):
    rag = make_rag("version")
    response = rag.ask(question)
    assert response["status"] == status
    assert any(word in response["answer"] for word in ("Hãy", "Vui lòng"))
    rag.retriever.search.assert_not_called()


@pytest.mark.parametrize("text", [
    "Thiết bị đã được vá.", "Máy chủ an toàn.", "Có 3 lỗ hổng.", "Có lỗ hổng mức nghiêm trọng.",
    "Mức độ nghiêm trọng thấp.", "Có lỗi.\\nKiểm tra lại.", "Only high severity issues.",
])
def test_vietnamese_summary_cannot_add_an_unsupported_claim(text):
    rag = make_rag("version")
    rag.llm.generate.return_value = text
    response = {"answer": "Danh sách", "affected_cves": ["CVE-2024-1234"]}
    rag._summarize_inventory("Liệt kê CVE", "CVE-2024-1234 | HIGH | 2024-01-02", response, None, "vi")
    assert response["answer"] == "Danh sách"
    assert response["summary_status"] == "invalid_summary"


def test_vietnamese_summary_accepts_supported_severity():
    rag = make_rag("version")
    rag.llm.generate.return_value = "Có lỗ hổng mức cao."
    response = {"answer": "Danh sách"}
    rag._summarize_inventory("Liệt kê CVE", "CVE-2024-1234 | HIGH | 2024-01-02", response, None, "vi")
    assert response["summary_status"] == "generated"
    assert response["answer"].endswith("Danh sách")
    assert parse_query("CVE-2024-1234 là gì?").language == "vi"


def test_cli_ranking_overrides_apply_to_one_run(monkeypatch):
    from rag.generation import cli

    defaults = Settings(rag_retrieval_mode="hybrid_structured", rag_reranker="cross_encoder", top_k=20)
    monkeypatch.setattr(cli, "get_settings", lambda: defaults)
    pipeline = Mock()
    pipeline.return_value.ask.return_value = {"status": "answered", "answer": "Example"}
    monkeypatch.setattr(cli, "RAG", pipeline)
    for flags, mode, reranker, top_k in [
        (["--retrieval-mode", "vector_only", "--reranker", "none", "--top-k", "7"], "vector_only", "none", 7),
        ([], "hybrid_structured", "cross_encoder", 20),
    ]:
        monkeypatch.setattr("sys.argv", ["ask", "--text", "Which CVEs affect BIND 9.18.19?", *flags])
        assert cli.main() == 0
        actual = pipeline.call_args.args[0]
        assert (actual.rag_retrieval_mode, actual.rag_reranker) == (mode, reranker)
        assert pipeline.return_value.ask.call_args.kwargs["top_k"] == top_k

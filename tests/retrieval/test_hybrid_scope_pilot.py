"""Regression cases from the English router and version-list pilot."""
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
                       product_config_file=Path("src/config/products.version-gold.json")),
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

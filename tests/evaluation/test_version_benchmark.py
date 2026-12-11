from pathlib import Path

from config.products import get_product_catalog
from evaluation.structured_version_answer import build_structured_version_answer, matches_question_filters, question_filters
from evaluation.version_benchmark import _rank_candidates
from rag.retrieval.bm25 import BM25Index
from rag.retrieval.models import ParsedQuery, QueryIntent, SearchResult


def test_vector_cutoff_counts_distinct_cves_across_documents():
    documents = [
        SearchResult("first", 0, "CVE-2026-0001", "overview", "First", "https://example.test"),
        SearchResult("duplicate", 0, "CVE-2026-0001", "overview", "Duplicate", "https://example.test"),
        SearchResult("second", 0, "CVE-2026-0002", "overview", "Second", "https://example.test"),
    ]
    catalog = get_product_catalog(Path("config/products.version-gold.json"))
    ranking = _rank_candidates(
        "Which vulnerabilities are documented?", [], documents, [0.9, 0.8, 0.7],
        BM25Index([item.text for item in documents]), catalog, top_k=2,
    )
    assert ranking["vector_only"][0] == [0, 2]


def test_compact_evidence_packs_30_cves_and_keeps_candidates_out_of_confirmed_output():
    documents = [
        SearchResult(f"match-{i}", 0, f"CVE-2026-{i:04d}", "overview", "Long description " * 100,
                     f"https://nvd.nist.gov/vuln/detail/CVE-2026-{i:04d}",
                     {"published": "2026-09-01", "cvss31_severity": "HIGH"})
        for i in range(1, 32)
    ]
    query = ParsedQuery(
        "Which CVEs published in 2026 affect nginx 1.24.0 and are rated HIGH?",
        QueryIntent.VERSION_INVENTORY, product_id="nginx", version="1.24.0",
    )
    year, severity = question_filters(query.original)
    assert (year, severity) == ("2026", "high")
    assert matches_question_filters(documents[0], year, severity)
    assert not matches_question_filters(documents[0], "2025", severity)
    assert not matches_question_filters(documents[0], year, "medium")

    context, answer = build_structured_version_answer(documents[:30], documents[30:], query, 6000)
    assert len(context.splitlines()) == 30
    assert len(context) <= 6000
    assert answer["affected_cves"] == [document.vulnerability_id for document in documents[:30]]
    assert [ref["url"] for ref in answer["citations"]] == [document.source_url for document in documents[:30]]
    assert answer["unverified_cve_candidates"][0]["vulnerability_id"] == documents[-1].vulnerability_id
    assert documents[-1].vulnerability_id not in context
    assert answer["context_truncated"] is False


def test_structured_citations_are_limited_to_the_evidence_that_fits():
    documents = [
        SearchResult(str(i), 0, f"CVE-2026-{i:04d}", "overview", "Evidence", "https://example.test")
        for i in range(1, 3)
    ]
    query = ParsedQuery("What affects nginx 1.24.0?", QueryIntent.VERSION_INVENTORY, version="1.24.0")
    first_line, _ = build_structured_version_answer(documents[:1], [], query, 6000)
    context, answer = build_structured_version_answer(documents, [], query, len(first_line))
    assert context == first_line
    assert answer["affected_cves"] == [documents[0].vulnerability_id]
    assert answer["context_truncated"] is True

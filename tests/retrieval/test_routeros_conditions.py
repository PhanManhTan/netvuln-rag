"""Regression tests for conditional CPEs and source-linked review lists."""
from dataclasses import replace

import pytest

from config.products import get_product_catalog
from config.settings import Settings
from data_pipeline.nvd import NVDAdapter
from data_pipeline.schemas import VersionRule, VulnerabilityRecord
from data_pipeline.versioning import MatchStatus, VersionMatcher
from rag.generation.structured_version_answer import build_structured_version_answer
from rag.retrieval.retriever import Retriever


def sample(edition="ltr", *, operator="OR", update="*", negate=False, vulnerable=True,
           end="7.18", exact_query=False):
    adapter = NVDAdapter(Settings(), get_product_catalog().by_id("routeros"))
    match = dict(criteria=f"cpe:2.3:o:mikrotik:routeros:*:{update}:*:*:{edition}:*:*:*",
                 vulnerable=vulnerable, versionStartIncluding="7.1", versionEndExcluding=end)
    config = dict(operator=operator, negate=negate, cpeMatch=[match])
    raw = dict(id="CVE-2025-0001", configurations=[config], published="2025-06-01")
    rules = [VersionRule(source_id="nvd:CVE-2025-0001", authority="nvd", status="affected",
                         exact_versions=("7.12",), literal_exact=True)] if exact_query else None
    record = adapter._normalize(raw, version_rules=rules)
    return VulnerabilityRecord.model_validate_json(record.model_dump_json(exclude_defaults=True))


def ask(record, question="Which vulnerabilities affect RouterOS 7.12?"):
    engine = Retriever(replace(Settings(), rag_retrieval_mode="hybrid_structured"), rank_structured=False)
    engine._records = {(record.product_id, record.vulnerability_id): record}
    bundle = engine.search(question, top_k=1)
    return build_structured_version_answer(bundle, 1200)[1]


@pytest.mark.parametrize("edition", ["ltr", "testing", "-"])
def test_missing_edition_stays_separate_even_for_an_exact_nvd_query(edition):
    record = sample(edition, exact_query=True)
    assert record.nvd_query_versions == ("7.12",)
    assert VersionMatcher().evaluate_record(record, "7.12").status == MatchStatus.UNKNOWN
    answer = ask(record)
    assert answer["status"] == "insufficient_evidence"
    assert answer["affected_cves"] == answer["citations"] == []
    pending, = answer["unverified_cve_candidates"]
    assert pending["conditions"] == [f"software_edition={edition}"]
    assert pending["url"].endswith(record.vulnerability_id)
    assert ask(record, f"Which CVEs affect RouterOS 7.12 software edition={edition}?")["affected_cves"] == [
        record.vulnerability_id]


@pytest.mark.parametrize("question", [
    "Which CVEs affect RouterOS 7.18?", "Which CVEs affect RouterOS 7.0?",
    "Which CVEs affect RouterOS 7.12 software edition=testing?",
    "Which CVEs published in 2023 affect RouterOS 7.12?",
])
def test_different_release_or_edition_does_not_appear_for_review(question):
    assert not ask(sample(), question)["unverified_cve_candidates"]


@pytest.mark.parametrize("kwargs", [dict(operator="AND"), dict(update="rc1"), dict(end="2021-01-04")])
def test_edition_alone_cannot_resolve_additional_requirements(kwargs):
    reply = ask(sample(**kwargs), "Which CVEs affect RouterOS 7.12 software edition=ltr?")
    assert not reply["affected_cves"]
    assert reply["unverified_cve_candidates"][0]["status"] == "unverified_conditions"


def test_plain_ranges_stay_confirmed_but_negated_or_environmental_matches_do_not():
    record = sample("*")
    assert ask(record)["affected_cves"] == [record.vulnerability_id]
    assert not sample(negate=True).conditional_cpes
    assert not sample(vulnerable=False).conditional_cpes

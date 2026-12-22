from pathlib import Path

import pytest

from config.products import get_product_catalog
from rag.retrieval.models import QueryIntent
from rag.retrieval.parser import parse_query


def test_parse_cve_and_version() -> None:
    parsed = parse_query(
        "FortiOS 7.2.5 có bị CVE-2024-21762 ảnh hưởng không?",
        default_product="fortios",
        product_aliases=("fortios",),
    )

    assert parsed.vulnerability_id == "CVE-2024-21762"
    assert parsed.product_id == "fortios"
    assert parsed.version == "7.2.5"
    assert parsed.intent == QueryIntent.VULNERABILITY_CHECK


def test_parse_version_inventory() -> None:
    parsed = parse_query(
        "FortiOS phiên bản 7.0.12 có lỗ hổng nào?",
        default_product="fortios",
        product_aliases=("fortios",),
    )

    assert parsed.version == "7.0.12"
    assert parsed.intent == QueryIntent.VERSION_INVENTORY


def test_parse_unicode_cve_in_version_question() -> None:
    parsed = parse_query(
        "Does OpenSSH 9.5p1 have ｃｖｅ‑2023‑51384?",
        default_product="openssh",
        product_aliases=("openssh",),
    )

    assert parsed.vulnerability_id == "CVE-2023-51384"
    assert parsed.version == "9.5p1"
    assert parsed.intent == QueryIntent.VULNERABILITY_CHECK


def test_product_alias_is_not_a_substring_of_an_unrelated_word() -> None:
    parsed = parse_query(
        "Are there weaknesses in opensshd?",
        default_product="openssh",
        product_aliases=("openssh",),
    )

    assert parsed.product_id is None


@pytest.mark.parametrize(("question", "expected"), [
    ("CVE mức High công bố năm 2026 của nginx 1.24.0?", ("nginx", "1.24.0", "2026", "high", None)),
    ("Những lỗi nghiêm trọng của OpenSSH 9.8p1 theo CVSS phiên bản 4.0?",
     ("openssh", "9.8p1", None, "critical", "4.0")),
    ("For BIND version 9.18.19, show applicable advisories disclosed in 2025 with severity: medium.",
     ("bind", "9.18.19", "2025", "medium", None)),
    ("CVSS version 3.0 severity: low for nginx Open Source v1.26.3.",
     ("nginx", "1.26.3", None, "low", "3.0")),
])
def test_filter_wording(question, expected):
    catalog = get_product_catalog(Path("src/config/products.json"))
    parsed = parse_query(question, catalog=catalog)
    assert parsed.intent == QueryIntent.VERSION_INVENTORY
    assert (parsed.product_id, parsed.version, parsed.published_year, parsed.severity, parsed.cvss_version) == expected


@pytest.mark.parametrize(("question", "severity", "year"), [
    ("CVE có mức độ nghiêm trọng cao của nginx 1.24.0", "high", None),
    ("lỗ hổng nghiêm trọng của OpenSSH 9.8p1", "critical", None),
    ("CVE công bố trong năm 2026 của nginx 1.24.0", None, "2026"),
    ("CVE năm 2026 của nginx 1.24.0", None, "2026"),
    ("Which HIGH severity CVEs affect nginx 1.24.0?", "high", None),
])
def test_reported_filter_regressions(question, severity, year):
    catalog = get_product_catalog(Path("src/config/products.json"))
    parsed = parse_query(question, catalog=catalog)
    assert parsed.intent == QueryIntent.VERSION_INVENTORY
    assert (parsed.severity, parsed.published_year) == (severity, year)
    assert not parsed.needs_filter_clarification


@pytest.mark.parametrize("question", [
    "List the CVEs for nginx 1.24.0 of any severity and any publication year.",
    "Liệt kê CVE cho nginx 1.24.0, kèm mức độ nghiêm trọng và năm công bố.",
])
def test_unrestricted_inventory_does_not_require_clarification(question):
    catalog = get_product_catalog(Path("src/config/products.json"))
    parsed = parse_query(question, catalog=catalog)
    assert parsed.intent == QueryIntent.VERSION_INVENTORY
    assert not parsed.needs_filter_clarification
    assert parsed.severity is parsed.published_year is None


@pytest.mark.parametrize(("question", "product", "version", "language"), [
    ("Which CVEs affect nginx/1.24.0?", "nginx", "1.24.0", "en"),
    ("List CVEs for OpenSSH_9.8p1.", "openssh", "9.8p1", "en"),
    ("OpenSSH bản 9.8p1 có lỗ hổng nào?", "openssh", "9.8p1", "vi"),
    ("CVE của OpenVPN Community / v2.6.8?", "openvpn", "2.6.8", "vi"),
    ("MikroTik RouterOS_v7.12 có CVE nào?", "routeros", "7.12", "vi"),
    ("Which vulnerabilities affect BIND9/9.18.19?", "bind", "9.18.19", "en"),
    ("CVE cho FortiOS bản v7.2.7?", "fortios", "7.2.7", "vi"),
])
def test_release_separators_preserve_the_original_question(question, product, version, language):
    query = parse_query(question, catalog=get_product_catalog())
    assert query.original == question
    assert (query.product_id, query.version, query.language) == (product, version, language)
    assert query.intent == QueryIntent.VERSION_INVENTORY
    assert not query.multiple_targets


@pytest.mark.parametrize("question", [
    "Which CVEs affect OpenSSH_9.7p1/9.8p1?",
    "CVE của BIND bản 9.18.19 và bản 9.18.20?",
    "Which CVEs affect OpenSSH/9.8p1 and nginx_1.24.0?",
])
def test_compact_release_spelling_still_requires_one_target(question):
    assert parse_query(question, catalog=get_product_catalog()).multiple_targets


@pytest.mark.parametrize("text", [
    "OpenSSH_server", "SomeOpenSSH_9.8p1", "OpenSSH_9.8p1_custom", "nginx_1.24.0_custom",
    "CVE của OpenSSH theo CVSS bản 3.1", "OpenSSH/beta", "OpenSSH bản vá 2026",
])
def test_separator_without_a_complete_product_release_is_not_a_version(text):
    assert parse_query(text, catalog=get_product_catalog()).version is None

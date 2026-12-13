"""Held-out filter wording, separate from the frozen RAG benchmark questions."""

from pathlib import Path

import pytest

from config.products import get_product_catalog
from rag.retrieval.models import QueryIntent
from rag.retrieval.parser import parse_query


@pytest.mark.parametrize(("question", "product", "version", "year", "severity", "cvss", "unresolved"), [
    ("Với OpenSSH 9.8p1, liệt kê CVE năm 2025 có mức độ nghiêm trọng thấp.",
     "openssh", "9.8p1", "2025", "low", None, ()),
    ("Những lỗ hổng bảo mật nghiêm trọng nào ảnh hưởng BIND 9.18.19 theo CVSS 4.0?",
     "bind", "9.18.19", None, "critical", "4.0", ()),
    ("Bản nginx Open Source v1.26.3 có CVE nào phát hành trong năm 2026?",
     "nginx", "1.26.3", "2026", None, None, ()),
    ("Mức độ: trung bình. Cho mình danh sách lỗ hổng của BIND 9.18.19.",
     "bind", "9.18.19", None, "medium", None, ()),
    ("Lỗ hổng mức độ nghiêm trọng: High, công bố trong năm 2026, của nginx 1.24.0 là gì?",
     "nginx", "1.24.0", "2026", "high", None, ()),
    ("CVSS phiên bản 3.1, severity of LOW, trên OpenSSH 9.8p1 có những CVE nào?",
     "openssh", "9.8p1", None, "low", "3.1", ()),
    ("Give me the medium-severity entries for nginx 1.26.3 disclosed during 2025.",
     "nginx", "1.26.3", "2025", "medium", None, ()),
    ("For ISC BIND 9.18.19, use publication year: 2026 and CVSS v3.0 severity is HIGH.",
     "bind", "9.18.19", "2026", "high", "3.0", ()),
    ("Show critical severity advisories for Portable OpenSSH 9.8p1.",
     "openssh", "9.8p1", None, "critical", None, ()),
    ("What published CVEs are known for nginx 1.24.0?",
     "nginx", "1.24.0", None, None, None, ()),
    ("Tra CVE cho nginx 1.24.0 theo mức độ nghiêm trọng.",
     "nginx", "1.24.0", None, None, None, ("severity",)),
    ("Lọc CVE của OpenSSH 9.8p1 theo năm gần đây.",
     "openssh", "9.8p1", None, None, None, ("published_year",)),
    ("Tìm CVE của BIND 9.18.19 từ năm 2024 đến 2026, mức High.",
     "bind", "9.18.19", None, "high", None, ("published_year",)),
    ("List critical or high severity CVEs that apply to nginx 1.24.0.",
     "nginx", "1.24.0", None, None, None, ("severity",)),
    ("For nginx 1.24.0, filter by severity: severe, using CVSS version 5.0.",
     "nginx", "1.24.0", None, None, None, ("severity", "cvss_version")),
])
def test_held_out_filter_paraphrase(question, product, version, year, severity, cvss, unresolved):
    catalog = get_product_catalog(Path("src/config/products.version-gold.json"))
    parsed = parse_query(question, catalog=catalog)
    assert parsed.intent == QueryIntent.VERSION_INVENTORY
    assert (parsed.product_id, parsed.version) == (product, version)
    assert (parsed.published_year, parsed.severity, parsed.cvss_version) == (year, severity, cvss)
    assert parsed.unresolved_filters == unresolved
    assert parsed.needs_filter_clarification == bool(unresolved)

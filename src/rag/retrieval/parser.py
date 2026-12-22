"""Parse natural-language questions into structured retrieval intents."""

from __future__ import annotations

import re
import unicodedata

from config.products import ProductCatalog
from rag.identifiers import find_cve_ids
from rag.retrieval.models import ParsedQuery, QueryIntent


RELEASE_NUMBER = r"[0-9]+(?:\.[0-9A-Za-z-]+)+(?!\w|\.\w)"
EXPLICIT_VERSION_PATTERN = re.compile(
    rf"\b(?:phiên\s*bản|versions?|releases?)\s*v?({RELEASE_NUMBER})",
    re.IGNORECASE,
)
NEXT_RELEASE = re.compile(
    r"\s*(?:,|/|&|and|or|vs\.?|versus|to|through|v\u00e0|ho\u1eb7c)\s*"
    rf"(?:(?:release|version|bản)\s+)?v?({RELEASE_NUMBER})", re.I,
)
CVSS_VERSION = re.compile(r"\bcvss\s*(?:(?:version|phiên bản|bản)\s*)?v?(\d+(?:\.\d+)+)\b", re.I)
CVSS_VERSION_INTENT = re.compile(r"\bcvss\s+(?:version|phiên bản|bản)\b", re.I)
CVSS_VERSIONS = {"4.0", "3.1", "3.0"}
YEAR = r"(?:19|20)\d{2}\b(?!\.\d)"
PUBLICATION_YEAR = re.compile(
    rf"\b(?:(?:published|disclosed|công bố|phát hành)\s+(?:(?:in|during|trong)\s+)?(?:năm\s+)?"
    rf"|(?:năm|year)\s*[:=]?\s*)({YEAR})", re.I,
)
PUBLICATION_INTENT = re.compile(
    r"\b(?:năm|year|(?:published|disclosed)\s+(?:in|during|before|after|since|between)"
    r"|(?:công bố|phát hành)\s+(?:trong|trước|sau|từ))\b", re.I,
)
YEAR_INTERVAL = re.compile(
    rf"\b(?:before|after|since|between|from|trước|sau|từ)\s+(?:năm\s+)?{YEAR}"
    rf"|\b{YEAR}\s*(?:[-–—/,]|to\b|through\b|and\b|or\b|đến\b|tới\b|và\b|hoặc\b)\s*{YEAR}", re.I,
)
SEVERITY_LABEL = re.compile(r"\bmức độ nghiêm trọng\b", re.I)
GRADE = r"critical|high|medium|low|nghiêm trọng|cao|trung bình|thấp"
SEVERITY = re.compile(
    rf"\b(?:rated|severity(?:\s+(?:of|is))?|mức(?:\s+độ)?)\s*[:=]?\s*(?P<after>{GRADE})\b"
    rf"|\b(?P<before>{GRADE})[\s-]+severity\b"
    r"|\b(?:lỗ hổng|lỗi|cves?)(?:\s+bảo mật)?\s+(?P<implicit>nghiêm trọng)\b",
    re.I,
)
SEVERITY_NAMES = {"nghiêm trọng": "critical", "cao": "high", "trung bình": "medium", "thấp": "low"}
SEVERITY_INTENT = re.compile(r"\b(?:severity|mức|rated)\b", re.I)
UNSUPPORTED_SEVERITY = re.compile(
    rf"\b(?:not|không phải|at least|từ mức)\s+(?:mức\s+)?(?:{GRADE})\b"
    rf"|\b(?:{GRADE})\s*(?:/|,|and\b|or\b|và\b|hoặc\b|đến\b)\s*(?:{GRADE})\b", re.I,
)
VIETNAMESE = re.compile(
    r"\b(?:lỗ hổng|lỗi|của|có|nào|liệt kê|ảnh hưởng|công bố|phát hành|phiên bản|bản|mức|năm|thống kê|"
    r"là gì|cho biết|giải thích|mô tả|tóm tắt|thiết bị|máy chủ|quét|vẽ|cho tôi|đã vá|trên|cảnh báo)\b", re.I,
)
FILTER_LABEL = r"(?:publication year|year|severity|năm công bố|năm|mức độ nghiêm trọng|mức độ|mức)"
NO_FILTER_REQUESTED = re.compile(
    rf"\b(?:any|all|mọi|bất kỳ)\s+{FILTER_LABEL}(?:s\b|\b)"
    rf"|\b{FILTER_LABEL}\s+nào\s+cũng\s+được\b", re.I,
)
DISPLAY_FIELDS = re.compile(
    rf"\b(?:include|show|display|kèm|hiển thị|ghi rõ)\s+(?:the\s+)?{FILTER_LABEL}\b"
    rf"(?:\s*(?:and\b|và\b|,)\s*{FILTER_LABEL}\b)*"
    r"(?=\s*(?:[.!?]|$|for each\b|của từng\b|cho từng\b))", re.I,
)


def _parse_filters(text: str) -> tuple[str | None, str | None, str | None, tuple[str, ...]]:
    years = {match[1] for match in PUBLICATION_YEAR.finditer(text)}
    years.update(re.findall(rf"(?<![-.])\b({YEAR})\s+(?:published|disclosed)\b", text, re.I))
    year = next(iter(years)) if len(years) == 1 and not YEAR_INTERVAL.search(text) else None

    severity_text = SEVERITY_LABEL.sub("severity", text)
    levels = set()
    for match in SEVERITY.finditer(severity_text):
        grade = (match["after"] or match["before"] or match["implicit"]).casefold()
        levels.add(SEVERITY_NAMES.get(grade, grade))
    severity = next(iter(levels)) if len(levels) == 1 and not UNSUPPORTED_SEVERITY.search(severity_text) else None

    cvss_versions = {match[1] for match in CVSS_VERSION.finditer(text)}
    cvss_version = next(iter(cvss_versions)) if len(cvss_versions) == 1 and cvss_versions <= CVSS_VERSIONS else None
    filter_intent = DISPLAY_FIELDS.sub("", NO_FILTER_REQUESTED.sub("", text))
    unresolved = tuple(name for name, needs_value in (
        ("published_year", year is None and (bool(years) or bool(PUBLICATION_INTENT.search(filter_intent)))),
        ("severity", severity is None and (bool(levels) or bool(SEVERITY_INTENT.search(filter_intent)))),
        ("cvss_version", cvss_version is None and (bool(cvss_versions) or bool(CVSS_VERSION_INTENT.search(text)))),
    ) if needs_value)
    return year, severity, cvss_version, unresolved


def parse_query(
    question: str,
    default_product: str | None = None,
    product_aliases: tuple[str, ...] = (),
    catalog: ProductCatalog | None = None,
) -> ParsedQuery:
    """Parse a query using a configurable product profile."""
    original = question.strip()
    text = " ".join(unicodedata.normalize("NFC", original).split())
    identifiers = find_cve_ids(text)
    vulnerability_id = identifiers[0] if identifiers else None

    alias_pairs: list[tuple[str, str]] = []
    if catalog:
        for profile in catalog.products:
            alias_pairs.extend((alias, profile.product_id) for alias in profile.all_aliases)
    else:
        alias_pairs.extend((alias, default_product or alias.lower()) for alias in product_aliases if alias)
    alias_pairs.sort(key=lambda item: len(item[0]), reverse=True)
    year, severity, cvss_version, unresolved = _parse_filters(text)
    release_text = CVSS_VERSION.sub(" ", text)
    matches = list(EXPLICIT_VERSION_PATTERN.finditer(release_text))
    products = {}
    for alias, key in alias_pairs:
        name = rf"(?<!\w){re.escape(alias)}"
        # Accept banner spellings only beside a known product. Keep underscores
        # in identifiers and slashes between two releases intact elsewhere.
        pattern = rf"{name}(?:\s+(?:bản\s+)?|\s*[/_]\s*)v?({RELEASE_NUMBER})"
        versions = list(re.finditer(pattern, release_text, re.I))
        if versions or re.search(rf"{name}(?!\w)", text, re.I):
            products[key] = None
        matches.extend(versions)
    product_id = next(iter(products), None)
    version = matches[0][1] if matches else None
    releases = {match[1].casefold() for match in matches}
    # Only extend a known release list. An unrelated IP or score is not a second target.
    for match in matches:
        following = NEXT_RELEASE.match(release_text, match.end())
        while following:
            releases.add(following[1].casefold())
            following = NEXT_RELEASE.match(release_text, following.end())

    if version and default_product:
        product_id = product_id or default_product

    if vulnerability_id and version:
        intent = QueryIntent.VULNERABILITY_CHECK
    elif product_id and version:
        intent = QueryIntent.VERSION_INVENTORY
    elif vulnerability_id:
        intent = QueryIntent.VULNERABILITY_DETAIL
    else:
        intent = QueryIntent.SEMANTIC

    # Accept only explicit CPE attributes for release questions. A version alone
    # does not identify the RouterOS release channel or imply an NA edition.
    editions = re.findall(r"\b(?:software edition|cpe edition)\s*=\s*(ltr|testing|-)(?=$|[\s,.?])", text, re.I)
    return ParsedQuery(
        original=original,
        software_edition=editions[0].casefold() if product_id == "routeros" and len(editions) == 1 else None,
        intent=intent,
        vulnerability_id=vulnerability_id,
        product_id=product_id,
        version=version,
        published_year=year,
        severity=severity,
        cvss_version=cvss_version,
        language="vi" if VIETNAMESE.search(text) else "en",
        unresolved_filters=unresolved,
        multiple_targets=len(products) > 1 or len(releases) > 1,
    )

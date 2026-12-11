"""Parse natural-language questions into structured retrieval intents."""

from __future__ import annotations

import re

from config.products import ProductCatalog
from rag.identifiers import find_cve_ids
from rag.retrieval.models import ParsedQuery, QueryIntent


EXPLICIT_VERSION_PATTERN = re.compile(
    r"\b(?:phiên\s*bản|version)\s*v?([0-9]+(?:\.[0-9A-Za-z-]+)+)",
    re.IGNORECASE,
)
CVSS_VERSION = re.compile(r"\bcvss\s*(?:(?:version|phiên bản)\s*)?v?(4\.0|3\.1|3\.0)\b", re.I)
PUBLICATION_YEAR = re.compile(r"\b(?:published|disclosed|công bố|phát hành)\s+(?:(?:in|năm)\s+)?(\d{4})\b", re.I)
SEVERITY = re.compile(
    r"\b(?:rated|severity(?:\s+of)?|mức(?:\s+độ)?)\s*[:=]?\s*"
    r"(critical|high|medium|low|nghiêm trọng|cao|trung bình|thấp)\b",
    re.I,
)
SEVERITY_NAMES = {"nghiêm trọng": "critical", "cao": "high", "trung bình": "medium", "thấp": "low"}


def parse_query(
    question: str,
    default_product: str | None = None,
    product_aliases: tuple[str, ...] = (),
    catalog: ProductCatalog | None = None,
) -> ParsedQuery:
    """Parse a query using a configurable product profile."""
    text = question.strip()
    identifiers = find_cve_ids(text)
    vulnerability_id = identifiers[0] if identifiers else None

    alias_pairs: list[tuple[str, str]] = []
    if catalog:
        for profile in catalog.products:
            alias_pairs.extend((alias, profile.product_id) for alias in profile.all_aliases)
    else:
        alias_pairs.extend((alias, default_product or alias.lower()) for alias in product_aliases if alias)
    alias_pairs.sort(key=lambda item: len(item[0]), reverse=True)
    product_id = next(
        (
            product_id
            for alias, product_id in alias_pairs
            if re.search(rf"(?<!\w){re.escape(alias)}(?!\w)", text, re.IGNORECASE)
        ),
        None,
    )

    cvss = CVSS_VERSION.search(text)
    year = PUBLICATION_YEAR.search(text)
    severity = SEVERITY.search(text)
    grade = severity[1].casefold() if severity else None
    version = None
    match = EXPLICIT_VERSION_PATTERN.search(CVSS_VERSION.sub("", text))
    if match:
        version = match.group(1)
    else:
        for alias, alias_product_id in alias_pairs:
            alias_pattern = re.compile(
                rf"(?<!\w){re.escape(alias)}\s+v?([0-9]+(?:\.[0-9A-Za-z-]+)+)",
                re.IGNORECASE,
            )
            match = alias_pattern.search(text)
            if match:
                version = match.group(1)
                product_id = alias_product_id
                break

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

    return ParsedQuery(
        original=text,
        intent=intent,
        vulnerability_id=vulnerability_id,
        product_id=product_id,
        version=version,
        published_year=year[1] if year else None,
        severity=SEVERITY_NAMES.get(grade, grade),
        cvss_version=cvss[1] if cvss else None,
    )

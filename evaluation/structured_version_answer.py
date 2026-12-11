"""Build a version answer and its citations from filtered NVD evidence."""

from __future__ import annotations

import re

from rag.retrieval.models import ParsedQuery, SearchResult


PUBLICATION_YEAR = re.compile(r"\b(?:published|disclosed)\s+(?:in\s+)?(\d{4})\b", re.IGNORECASE)
SEVERITY = re.compile(r"\b(?:rated|severity(?:\s+of)?)\s+(critical|high|medium|low)\b", re.IGNORECASE)


def matches_question_filters(document: SearchResult, year: str | None, severity: str | None) -> bool:
    published = document.payload.get("published", "")
    grade = document.payload.get("cvss31_severity", "")
    return (year is None or published[:4] == year) and (severity is None or grade.casefold() == severity)


def question_filters(question: str) -> tuple[str | None, str | None]:
    year = PUBLICATION_YEAR.search(question)
    severity = SEVERITY.search(question)
    return year[1] if year else None, severity[1].casefold() if severity else None


def build_structured_version_answer(
    selected: list[SearchResult],
    unverified: list[SearchResult],
    query: ParsedQuery,
    max_chars: int,
) -> tuple[str, dict]:
    lines = []
    sources = []
    used_chars = 0
    for document in selected:
        source_id = f"S{len(sources) + 1}"
        cve_id = document.vulnerability_id
        severity = document.payload.get("cvss31_severity", "unreported")
        published = document.payload.get("published", "unreported")
        line = (
            f"[{source_id}] {cve_id} | {severity} | {published} | "
            f"affected for {query.version} per CPE | {document.source_url}"
        )
        line_cost = len(line) + bool(lines)
        if used_chars + line_cost > max_chars:
            continue
        used_chars += line_cost
        lines.append(line)
        sources.append({"source_id": source_id, "vulnerability_id": cve_id, "url": document.source_url})

    identifiers = [item["vulnerability_id"] for item in sources]
    candidates = [
        {"vulnerability_id": item.vulnerability_id, "url": item.source_url, "status": "unverified_missing_cpe"}
        for item in unverified
    ]
    if sources:
        answer = f"The indexed CPE evidence reports {len(sources)} CVEs for the requested scope.\n" + "\n".join(lines)
    else:
        answer = "The indexed CPE evidence is insufficient to determine affected CVEs for the requested scope."
    if candidates:
        candidate_ids = ", ".join(candidate["vulnerability_id"] for candidate in candidates)
        answer += f"\n\nCandidates without CPE data, pending verification: {candidate_ids}."
    verdict = "affected" if sources else "insufficient_evidence"
    return "\n".join(lines), {
        "status": "answered" if sources else "insufficient_evidence",
        "answer": answer,
        "verdict": verdict,
        "asserted_cves": identifiers,
        "affected_cves": identifiers,
        "citations": sources,
        "answer_format": "structured_cpe",
        "unverified_cve_candidates": candidates,
        "context_truncated": len(identifiers) < len(selected),
    }

"""Shared answer envelope, independent of provider-specific API features."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from rag.identifiers import CVE_PATTERN, find_cve_ids, normalize_dashes


ANSWER_SCHEMA_VERSION = "1.0"
VERDICTS = frozenset({"affected", "not_affected", "insufficient_evidence", "answered"})
CITATION_PATTERN = re.compile(r"[\[【]\s*(S[0-9]+)\s*[\]】]", re.IGNORECASE)
STRUCTURED_ANSWER_INSTRUCTION = """
Return exactly one JSON object, without Markdown fences or surrounding text:
{"verdict": "affected|not_affected|insufficient_evidence", "answer": "Explanation with [S1] citations when sources are supplied", "asserted_cves": ["CVE-YYYY-NNNN"], "affected_cves": []}
The verdict describes the conclusion for the question, not advice about another version.
For a supported CVE list or description, use affected. Use not_affected only with
explicit support for that conclusion for the requested scope; absence
of a CVE from a search is not evidence of safety. State platform/configuration
conditions and limitations from the evidence. Use insufficient_evidence when the
requested conclusion cannot be established. asserted_cves lists CVEs substantively
identified or adjudicated in the answer (including explicitly not affected ones),
excluding IDs merely repeated as unconfirmed questions. Preserve any supported
partial assertions even when the overall verdict is insufficient_evidence. Every
asserted ID must also appear in answer. Cite supporting evidence by default, even
when the question does not ask for sources. Put the supplied source label next
to each supported CVE claim. Do not put unsupported claims in answer.
For questions about a software version, affected_cves is the subset of asserted_cves
you identify as affecting the requested version within the requested filters.
Use [] when there are no supported positive matches or the question has no version scope.
""".strip()
VERSION_LIST_ANSWER_INSTRUCTION = (
    "For a version-list question, keep the introduction to one short sentence. "
    "List each matching CVE once in answer, with its source label next to it. "
    "Give per-CVE explanations only when requested. Keep the JSON fields above."
)


def find_citation_ids(answer: str) -> set[str]:
    return {source_id.upper() for source_id in CITATION_PATTERN.findall(answer)}


@dataclass(frozen=True)
class ParsedAnswer:
    answer: str
    verdict: str | None = None
    asserted_cves: tuple[str, ...] | None = None
    structured: bool = False
    error: str | None = None
    affected_cves: tuple[str, ...] | None = None


def _parse_cve_list(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        return None
    normalized = tuple(dict.fromkeys(normalize_dashes(item.strip()).upper() for item in value))
    return normalized if all(CVE_PATTERN.fullmatch(item) for item in normalized) else None


def parse_answer(text: str) -> ParsedAnswer:
    """Validate an envelope; keep old prose explicitly distinguishable in logs.

    Invalid JSON is never silently converted into a successful legacy answer.
    Semantic correctness still needs evidence review; a valid envelope is only
    a format contract.
    """
    original = text.strip()
    candidate = original
    fenced = re.fullmatch(r"```(?:json)?\s*\n?(.*?)\n?```", candidate, re.DOTALL | re.IGNORECASE)
    if fenced:
        candidate = fenced.group(1).strip()
    if not candidate.startswith(("{", "[")):
        if original.startswith("```") or re.search(r'\{\s*"(?:verdict|answer|asserted_cves)"\s*:', candidate):
            return ParsedAnswer(original, structured=True, error="invalid_structured_answer")
        if not original:
            return ParsedAnswer(original, error="empty_answer")
        return ParsedAnswer(original)
    try:
        payload = json.loads(candidate, object_pairs_hook=_unique_keys)
    except (ValueError, TypeError):
        return ParsedAnswer(original, structured=True, error="invalid_structured_answer")
    if not isinstance(payload, dict):
        return ParsedAnswer(original, structured=True, error="answer_must_be_an_object")
    verdict = payload.get("verdict")
    answer = payload.get("answer")
    if not isinstance(verdict, str) or verdict not in VERDICTS:
        return ParsedAnswer(original, structured=True, error="invalid_verdict")
    if not isinstance(answer, str) or not answer.strip():
        return ParsedAnswer(original, structured=True, error="invalid_answer_text")
    normalized = _parse_cve_list(payload.get("asserted_cves"))
    if normalized is None:
        return ParsedAnswer(answer.strip(), structured=True, error="invalid_asserted_cves")
    if set(normalized) - set(find_cve_ids(answer)):
        return ParsedAnswer(answer.strip(), structured=True, error="asserted_cve_missing_from_answer")
    if verdict in {"affected", "not_affected"} and find_cve_ids(answer) and not normalized:
        return ParsedAnswer(answer.strip(), structured=True, error="missing_asserted_cves_for_verdict")
    affected = None
    if "affected_cves" in payload:
        affected = _parse_cve_list(payload["affected_cves"])
        if affected is None or set(affected) - set(normalized) or (verdict == "not_affected" and affected):
            return ParsedAnswer(answer.strip(), structured=True, error="invalid_affected_cves")
    return ParsedAnswer(answer.strip(), verdict, normalized, structured=True, affected_cves=affected)


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result

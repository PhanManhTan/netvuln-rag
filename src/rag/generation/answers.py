"""Parse model answers and check their CVE identifiers and citations."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from rag.identifiers import CVE_PATTERN, find_cve_ids, normalize_dashes


ANSWER_SCHEMA_VERSION = "1.0"
VERDICTS = frozenset({"affected", "not_affected", "insufficient_evidence", "answered"})
CITATION_PATTERN = re.compile(r"[\[【]\s*(S[0-9]+)\s*[\]】]", re.IGNORECASE)
SOURCE_LIST_SEPARATOR = "\n\nSources:\n"
STRUCTURED_ANSWER_INSTRUCTION = """
Return exactly one JSON object, without Markdown fences or surrounding text:
{"verdict": "affected|not_affected|insufficient_evidence", "answer": "Explanation with [S1] citations when sources are supplied", "asserted_cves": ["CVE-YYYY-NNNN"], "affected_cves": []}
The answer field must be one nonempty string. Never return an array of objects there.
The two CVE fields must be arrays of unique strings. The order of IDs is irrelevant.
Keep the provided source label attached to each ID, even if you change the display order.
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
VERSION_LIST_SELECTION_INSTRUCTION = (
    'Return one JSON object with exactly this shape: {"affected_sources": ["S1", "S3"]}. '
    "Select one supplied source label for each distinct CVE that the evidence establishes applies "
    "to the requested software version and matches every requested filter, including year or severity. "
    "Omit sources with uncertain applicability. Use an empty array when no match is established. "
    "Return only the JSON object, with no Markdown or explanation."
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


def parse_version_list_selection(text: str, evidence: dict[str, str]) -> ParsedAnswer:
    """Render a version-list answer from source labels selected by the model."""
    try:
        payload = json.loads(text, object_pairs_hook=_unique_keys)
    except ValueError:
        return ParsedAnswer(text, structured=True, error="invalid_structured_answer")
    if not isinstance(payload, dict) or payload.keys() != {"affected_sources"}:
        return ParsedAnswer(text, structured=True, error="invalid_affected_sources")
    labels = payload["affected_sources"]
    if not isinstance(labels, list) or any(not isinstance(label, str) or label not in evidence for label in labels):
        return ParsedAnswer(text, structured=True, error="invalid_affected_sources")

    selected: dict[str, str] = {}
    for label in labels:
        selected.setdefault(evidence[label], label)
    if not selected:
        return ParsedAnswer("The supplied evidence is insufficient to identify any matching CVEs.", "insufficient_evidence", (),
                            structured=True, affected_cves=())
    cves = tuple(selected)
    answer = "\n".join(f"- {cve} [{label}]" for cve, label in selected.items())
    return ParsedAnswer(answer, "affected", cves, structured=True, affected_cves=cves)


URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.I)


def _invalid_citations(answer: str, claims: set[str], citations: list[dict[str, str]]) -> set[str]:
    """Check the labels following each claim, even when a line contains several claims."""
    sources = {item["source_id"]: item for item in citations}
    invalid = claims - {source["vulnerability_id"].upper() for source in citations}
    for line in normalize_dashes(answer).splitlines():
        # An NVD URL can repeat the ID. Keep offsets aligned with the original line.
        masked = URL_PATTERN.sub(lambda match: " " * len(match[0]), line)
        mentions = list(CVE_PATTERN.finditer(masked))
        for index, mention in enumerate(mentions):
            cve = mention[0].upper()
            if cve not in claims:
                continue
            end = mentions[index + 1].start() if index + 1 < len(mentions) else len(line)
            span = line[mention.end():end]
            labels = find_citation_ids(span)
            if not labels or any(
                label not in sources or sources[label]["vulnerability_id"].upper() != cve
                for label in labels
            ):
                invalid.add(cve)
                continue
            urls = {sources[label]["url"] for label in labels}
            if any(url.rstrip(".,)]") not in urls for url in URL_PATTERN.findall(span)):
                invalid.add(cve)
    return invalid


def ground_answer(
    parsed: ParsedAnswer,
    raw_answer: str,
    sources: list[dict[str, str]],
    allowed_cves: set[str],
) -> dict[str, Any]:
    """Accept identifiers and citation labels only from the retrieved evidence."""
    trace = {
        "raw_answer": raw_answer,
        "answer_format": "structured" if parsed.structured else "legacy",
        "verdict_source": "structured" if parsed.structured else "legacy_text",
        "verdict": parsed.verdict,
        "asserted_cves": list(parsed.asserted_cves) if parsed.asserted_cves is not None else None,
        "affected_cves": list(parsed.affected_cves) if parsed.affected_cves is not None else None,
    }
    if parsed.error:
        return {
            **trace,
            "status": "error",
            "answer": "The model response did not match the required format.",
            "output_error": parsed.error,
            "citations": [],
        }

    cited_ids = find_citation_ids(parsed.answer)
    rejected_cves = set(find_cve_ids(parsed.answer)) - allowed_cves
    rejected_sources = cited_ids - {source["source_id"] for source in sources}
    citations = [source for source in sources if source["source_id"] in cited_ids and source.get("url")]
    claims = set(parsed.asserted_cves or ())
    abstained = parsed.verdict == "insufficient_evidence" and not claims
    if not abstained:
        claims.update(find_cve_ids(parsed.answer))
    missing = _invalid_citations(parsed.answer, claims, citations)
    links = {link.rstrip(".,)]") for link in URL_PATTERN.findall(parsed.answer)}
    rejected_links = links - {source["url"] for source in citations}
    if rejected_cves or rejected_sources or rejected_links or missing or (not abstained and not citations):
        return {
            **trace,
            "status": "insufficient_evidence",
            "answer": "The model response contained CVE IDs or citations unsupported by the retrieved evidence.",
            "verdict": "insufficient_evidence",
            "model_verdict": parsed.verdict,
            "model_asserted_cves": trace["asserted_cves"],
            "asserted_cves": [],
            "affected_cves": [],
            "output_error": "unsupported_identifier_or_citation",
            "rejected_cves": sorted(rejected_cves),
            "rejected_source_ids": sorted(rejected_sources),
            "uncited_cves": sorted(missing),
            "rejected_urls": sorted(rejected_links),
            "citations": [],
        }

    answer = parsed.answer
    if citations:
        lines = [f"- [{item['source_id']}] {item['vulnerability_id']}: {item['url']}" for item in citations]
        answer = answer.rstrip() + SOURCE_LIST_SEPARATOR + "\n".join(lines)
    return {**trace, "status": "answered", "answer": answer, "citations": citations}


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result

"""Create source-attributed text chunks from validated records."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterator

from config.settings import ChunkOptions
from data_pipeline.schemas import SourceReference, TextChunk, VersionRule, VulnerabilityRecord


def format_version_rule(rule: VersionRule) -> str:
    pieces: list[str] = []
    if rule.all_versions:
        pieces.append("all explicitly covered versions")
    if rule.branch:
        pieces.append(f"branch {rule.branch}")
    if rule.exact_versions:
        pieces.append("exact " + ", ".join(rule.exact_versions))
    labels = (
        (rule.version_start_including, ">="),
        (rule.version_start_excluding, ">"),
        (rule.version_end_including, "<="),
        (rule.version_end_excluding, "<"),
    )
    pieces.extend(f"version {operator} {value}" for value, operator in labels if value)
    return "; ".join(pieces) or "unknown coverage"


def _make_chunk(
    record: VulnerabilityRecord,
    section: str,
    text: str,
    source_id: str,
    source_url: str,
    branch: str | None,
    ordinal: int,
    version_rule: VersionRule | None = None,
) -> TextChunk:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    identity = f"{record.record_id}|{source_id}|{section}|{branch or ''}|{ordinal}|{digest}"
    return TextChunk(
        chunk_id=hashlib.sha256(identity.encode("utf-8")).hexdigest(),
        record_id=record.record_id,
        vulnerability_id=record.vulnerability_id,
        product_id=record.product_id,
        vendor=record.vendor,
        product=record.product,
        section=section,
        branch=branch,
        text=text,
        source_id=source_id,
        source_url=source_url,
        content_hash=digest,
        version_rule=version_rule,
    )


def _split_text(text: str, options: ChunkOptions) -> Iterator[str]:
    limit = options.max_chars
    if not limit or len(text) <= limit:
        yield text
        return
    overlap = options.overlap_chars or 0
    step = limit - overlap
    for start in range(0, len(text) - overlap, step):
        yield text[start : start + limit]


def _token_windows(header: str, text: str, limit: int, count: Callable[[str], int]) -> Iterator[str]:
    """Keep a CVE's identity and rule on every part. Prefer complete sentences."""
    while count(header + text) > limit:
        low, high = 0, len(text)
        while low + 1 < high:
            end = (low + high) // 2
            if count(header + text[:end]) <= limit:
                low = end
            else:
                high = end
        if not low:
            raise ValueError("CHUNK_MAX_TOKENS is too small for the CVE header, version rule and text")
        sentences = [match.end() for match in re.finditer(r"(?<=[.!?])\s+|\n+", text[:low])]
        words = [match.end() for match in re.finditer(r"\s+", text[:low])]
        boundary = sentences[-1] if sentences else (words[-1] if words else low)
        # Keep the CVSS/CWE footer with descriptive text instead of indexing a label-only fragment.
        footer = text.find("\nCVSS:")
        if footer > 0 and boundary > footer:
            earlier = [pos for pos in sentences if pos < footer]
            if not earlier:
                earlier = [pos for pos in words if pos <= footer * 2 // 3]
            if earlier and count(header + text[earlier[-1]:]) <= limit:
                boundary = earlier[-1]
            elif "Applicability limitations:" not in text[footer:]:
                # A very small budget may only fit the final word alongside the footer.
                last_word = next((pos for pos in reversed(words) if pos < footer), None)
                if last_word and count(header + text[last_word:]) <= limit:
                    boundary = last_word
        end = boundary if count(header + text[:boundary]) <= limit else low
        yield header + text[:end]
        text = text[end:]
    yield header + text


def create_chunks(
    value: VulnerabilityRecord | dict[str, object], *, options: ChunkOptions | None = None,
    count_tokens: Callable[[str], int] | None = None,
) -> list[TextChunk]:
    """Create chunks where every row is attributable to exactly one source."""

    selected = options if options is not None else ChunkOptions.from_env()
    record = value if isinstance(value, VulnerabilityRecord) else VulnerabilityRecord.model_validate(value)
    sources = {source.source_id: source for source in record.sources}
    chunks: list[TextChunk] = []

    def add(
        section: str, header: str, body: str, source: SourceReference,
        branch: str | None = None, rule: VersionRule | None = None,
    ) -> None:
        if selected.sections is not None and section not in selected.sections:
            return
        if selected.max_tokens:
            if count_tokens is None:
                raise ValueError("Token-based chunking requires the embedding tokenizer")
            windows = _token_windows(header, body, selected.max_tokens, count_tokens)
        else:
            windows = _split_text(header + body, selected)
        for window in windows:
            chunks.append(_make_chunk(record, section, window, source.source_id, source.url, branch, len(chunks), rule))

    nvd_sources = [source for source in record.sources if source.authority == "nvd"]
    overview_sources = nvd_sources or list(record.sources[:1])
    for source in overview_sources:
        cvss = record.cvss or {}
        header = f"{record.vulnerability_id} — {record.display_name}.\n"
        text = (
            f"Description: {record.description or 'No description supplied.'}\n"
            f"CVSS: {cvss.get('score', 'unknown')} ({cvss.get('severity', 'unknown')}).\n"
            f"CWE: {', '.join(record.weaknesses) or 'unknown'}."
        )
        if record.applicability_notes:
            text += "\nApplicability limitations: " + " ".join(record.applicability_notes)
        add("overview", header, text, source)

    for rule in record.effective_rules:
        source = sources[rule.source_id]
        header = (
            f"{record.vulnerability_id} {record.display_name}: {rule.status}. "
            f"Coverage: {format_version_rule(rule)}. Evidence: "
        )
        add("applicability", header, rule.evidence_text, source, rule.branch, rule)
        if rule.fixed_versions:
            remediation = (
                f"{record.vulnerability_id} remediation for {record.display_name}: "
                f"fixed versions {', '.join(rule.fixed_versions)}. Evidence: "
            )
            add("remediation", remediation, rule.evidence_text, source, rule.branch, rule)
    return chunks

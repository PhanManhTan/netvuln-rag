"""Create source-attributed text chunks from validated records."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator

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


def create_chunks(
    value: VulnerabilityRecord | dict[str, object], *, options: ChunkOptions | None = None,
) -> list[TextChunk]:
    """Create chunks where every row is attributable to exactly one source."""

    selected = options if options is not None else ChunkOptions.from_env()
    record = value if isinstance(value, VulnerabilityRecord) else VulnerabilityRecord.model_validate(value)
    sources = {source.source_id: source for source in record.sources}
    chunks: list[TextChunk] = []

    def add(
        section: str, text: str, source: SourceReference, branch: str | None = None, rule: VersionRule | None = None,
    ) -> None:
        if selected.sections is None or section in selected.sections:
            for part in _split_text(text, selected):
                chunks.append(_make_chunk(record, section, part, source.source_id, source.url, branch, len(chunks), rule))

    nvd_sources = [source for source in record.sources if source.authority == "nvd"]
    overview_sources = nvd_sources or list(record.sources[:1])
    for source in overview_sources:
        cvss = record.cvss or {}
        text = (
            f"{record.vulnerability_id} — {record.display_name}.\n"
            f"Description: {record.description or 'No description supplied.'}\n"
            f"CVSS: {cvss.get('score', 'unknown')} ({cvss.get('severity', 'unknown')}).\n"
            f"CWE: {', '.join(record.weaknesses) or 'unknown'}."
        )
        if record.applicability_notes:
            text += "\nApplicability limitations: " + " ".join(record.applicability_notes)
        add("overview", text, source)

    for rule in record.effective_rules:
        source = sources[rule.source_id]
        text = (
            f"{record.vulnerability_id} {record.display_name}: {rule.status}. "
            f"Coverage: {format_version_rule(rule)}. Evidence: {rule.evidence_text}"
        )
        add("applicability", text, source, rule.branch, rule)
        if rule.fixed_versions:
            remediation = (
                f"{record.vulnerability_id} remediation for {record.display_name}: "
                f"fixed versions {', '.join(rule.fixed_versions)}. Evidence: {rule.evidence_text}"
            )
            add("remediation", remediation, source, rule.branch, rule)
    return chunks

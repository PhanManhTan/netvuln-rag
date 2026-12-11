"""Build a complete version inventory before budgeting the model summary."""

from rag.retrieval.models import SearchBundle


def build_structured_version_answer(bundle: SearchBundle, max_chars: int) -> tuple[str, dict]:
    lines = []
    citations = []
    prompt_ids = []
    prompt_lines = []
    remaining = max_chars
    for document in bundle.results:
        source_id = f"S{len(citations) + 1}"
        cve = document.vulnerability_id
        severity = document.payload.get("severity") or "unreported"
        published = (document.payload.get("published") or "unreported")[:10]
        line = f"[{source_id}] {cve} | {severity} | {published} | {document.source_url}"
        lines.append(line)
        citations.append({"source_id": source_id, "vulnerability_id": cve, "url": document.source_url})
        summary_line = f"{cve} | {severity} | {published}"
        cost = len(summary_line) + bool(prompt_lines)
        if cost <= remaining:
            remaining -= cost
            prompt_lines.append(summary_line)
            prompt_ids.append(cve)

    identifiers = [item["vulnerability_id"] for item in citations]
    candidates = [
        {"vulnerability_id": item.vulnerability_id, "url": item.source_url, "status": "unverified_missing_cpe"}
        for item in bundle.unverified_candidates
    ]
    product_version = f"{bundle.query.product_id} {bundle.query.version}"
    if lines:
        answer = f"The indexed NVD CPE records identify {len(lines)} CVEs for {product_version} in the requested scope.\n"
        answer += "\n".join(lines)
    else:
        answer = f"The indexed NVD CPE evidence is insufficient to identify applicable CVEs for {product_version}."
    if candidates:
        candidate_ids = ", ".join(candidate["vulnerability_id"] for candidate in candidates)
        answer += f"\n\nNVD candidates without CPE data, pending verification: {candidate_ids}."
    return "\n".join(prompt_lines), {
        "status": "answered" if citations else "insufficient_evidence",
        "answer": answer,
        "verdict": "affected" if citations else "insufficient_evidence",
        "asserted_cves": identifiers,
        "affected_cves": identifiers,
        "citations": citations,
        "answer_format": "structured_cpe",
        "unverified_cve_candidates": candidates,
        "context_truncated": len(prompt_ids) < len(identifiers),
        "prompt_cves": prompt_ids,
        "prompt_evidence_count": len(prompt_ids),
        "confirmed_evidence_count": len(identifiers),
    }

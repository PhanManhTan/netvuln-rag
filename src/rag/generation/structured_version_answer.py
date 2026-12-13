"""Build a complete version inventory before budgeting the model summary."""

from rag.retrieval.models import SearchBundle


def build_structured_version_answer(bundle: SearchBundle, max_chars: int) -> tuple[str, dict]:
    vietnamese = bundle.query.language == "vi"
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
        shown_severity = "chưa có dữ liệu" if vietnamese and severity == "unreported" else severity
        shown_date = "chưa có dữ liệu" if vietnamese and published == "unreported" else published
        line = f"[{source_id}] {cve} | {shown_severity} | {shown_date} | {document.source_url}"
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
        heading = (
            f"Dữ liệu CPE của NVD xác nhận {len(lines)} CVE cho {product_version} trong phạm vi đã hỏi."
            if vietnamese else
            f"The indexed NVD CPE records identify {len(lines)} CVEs for {product_version} in the requested scope."
        )
        answer = heading + "\n" + "\n".join(lines)
    else:
        answer = (
            f"Dữ liệu CPE của NVD chưa đủ để xác định CVE ảnh hưởng đến {product_version} trong phạm vi đã hỏi."
            if vietnamese else f"The indexed NVD CPE evidence is insufficient to identify applicable CVEs for {product_version}."
        )
    if candidates:
        candidate_ids = ", ".join(candidate["vulnerability_id"] for candidate in candidates)
        label = "Ứng viên thiếu dữ liệu CPE, cần xác minh" if vietnamese else "NVD candidates without CPE data, pending verification"
        answer += f"\n\n{label}: {candidate_ids}."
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

"""Compare dense and CPE-filtered hybrid retrieval on a frozen NVD snapshot."""

from __future__ import annotations

import argparse
import json
import time
from collections import defaultdict
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

from config.products import get_product_catalog
from config.settings import get_settings
from data_pipeline.chunker import format_version_rule
from data_pipeline.nvd import NVDAdapter, cve_url
from data_pipeline.schemas import VersionRule
from data_pipeline.versioning import MatchStatus, VersionMatcher
from evaluation.client import BenchmarkClient
from evaluation.lab_dataset import read_jsonl
from evaluation.llm_metrics import summarize_generation
from evaluation.qa_rubric import read_answers, read_nvd_records, score_qa
from evaluation.structured_version_answer import (
    build_structured_version_answer,
    matches_question_filters,
    question_filters,
)
from rag.generation.chatbot import RAGChatbot
from rag.identifiers import find_cve_ids
from rag.retrieval.bm25 import BM25Index
from rag.retrieval.models import SearchResult
from rag.retrieval.parser import parse_query
from rag.retrieval.retriever import format_evidence_context


LEGACY_MODES = ("vector_only", "hybrid_cpe")
STRUCTURED_MODE = "hybrid_structured"
MODES = (*LEGACY_MODES, STRUCTURED_MODE)
DEFAULT_CATALOG = Path("config/products.version-gold.json")


def _read(path: Path) -> dict:
    return json.loads(path.read_bytes())


def _digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _has_unconditional_cpe(profile, raw: dict) -> bool:
    return any(
        match.get("vulnerable") is True
        and tuple(match["criteria"].split(":")[2:5]) in profile.cpe_families
        and not conditions
        for match, conditions in NVDAdapter._walk_cpe_matches(raw.get("configurations"))
    )


def _from_snapshot(snapshot: Path, catalog, settings, manifest: dict) -> tuple[list, list[SearchResult]]:
    supplemental = _read(Path(manifest["supplemental_snapshot"]["path"]))["vulnerabilities"]
    records = []
    documents = []
    for profile in catalog.products:
        adapter = NVDAdapter(settings, profile)
        raw_records = {}
        exact_hits = defaultdict(set)
        extra_directories = [Path(source["path"]) for source in manifest.get("additional_crawls", [])
                             if source["product_id"] == profile.product_id]
        for directory in [*sorted((snapshot / profile.product_id).glob("cves*")), *extra_directories]:
            crawl = _read(directory / "manifest.json")
            if crawl["status"] != "completed" or crawl["downloaded"] != crawl["total_results"]:
                raise ValueError(f"Incomplete NVD crawl: {directory}")
            version_by_page = {
                page: query["version"] for query in crawl.get("version_queries", []) for page in query["pages"]
            }
            for page in crawl["pages"]:
                for item in _read(directory / page)["vulnerabilities"]:
                    raw = item["cve"]
                    identifier = raw["id"]
                    raw_records[identifier] = raw
                    if page in version_by_page and _has_unconditional_cpe(profile, raw):
                        exact_hits[identifier].add(version_by_page[page])
        names = set(profile.all_aliases)
        for item in supplemental:
            raw = item["cve"]
            if any(
                (affected.get("vendor") or "").casefold() == profile.vendor
                and (affected.get("product") or "").casefold() in names
                for group in raw.get("affected", [])
                for affected in group.get("affectedData", [])
            ):
                raw_records.setdefault(raw["id"], raw)

        for identifier, raw in sorted(raw_records.items()):
            if raw.get("vulnStatus", "").casefold() == "rejected":
                continue
            record = adapter._normalize(raw)
            version_hits = sorted(exact_hits[identifier])
            if version_hits:
                membership = VersionRule(
                    source_id=record.sources[0].source_id,
                    authority="nvd",
                    status="affected",
                    literal_exact=True,
                    exact_versions=tuple(version_hits),
                    evidence_text="Exact CPE matches returned by NVD for upstream releases.",
                )
                record = record.model_copy(update={"applicability": (*record.applicability, membership)})
            scores = raw.get("metrics", {}).get("cvssMetricV31", [])
            primary = min(scores, key=lambda item: (item.get("type") != "Primary", item.get("source") != "nvd@nist.gov",
                                                    item.get("source", "")), default={})
            severity = primary.get("cvssData", {}).get("baseSeverity") or "unreported"
            text = f"{record.display_name}. Published {raw['published'][:10]}. CVSS v3.1: {severity}."
            if version_hits:
                text += f" Exact CPE versions: {', '.join(version_hits)}."
            elif record.applicability:
                text += " Version coverage: " + " / ".join(dict.fromkeys(map(format_version_rule, record.applicability)))[:260] + "."
            if record.description:
                text += " " + " ".join(record.description.split())[:150]
            records.append(record)
            documents.append(SearchResult(record.record_id, 0.0, identifier, "overview", text, cve_url(identifier), {
                "published": raw["published"][:10],
                "cvss31_severity": severity,
                "has_cpe_configurations": bool(raw.get("configurations")),
            }))
    return records, documents


def _rank_candidates(question, records, documents, dense, bm25, catalog, top_k):
    query = parse_query(question, catalog=catalog)
    matcher = VersionMatcher()
    vector_rank = sorted(range(len(documents)), key=lambda index: -dense[index])
    matches = {}
    if query.product_id and query.version:
        for index, record in enumerate(records):
            if record.product_id == query.product_id:
                decision = matcher.evaluate_record(record, query.version)
                if decision.status == MatchStatus.AFFECTED:
                    matches[index] = decision
    lexical = bm25.scores(question)
    dense_scope = [index for index in vector_rank if index in matches]
    lexical_scope = sorted((index for index in matches if lexical[index] > 0), key=lambda index: -lexical[index])
    scores = defaultdict(float)
    for sequence in (dense_scope, lexical_scope):
        for rank, index in enumerate(sequence, 1):
            scores[index] += 1 / (60 + rank)
    hybrid_rank = sorted(dense_scope, key=lambda index: -scores[index])

    def top_documents(ranking):
        first_by_cve = {}
        for index in ranking:
            first_by_cve.setdefault(documents[index].vulnerability_id, index)
        return list(first_by_cve.values())[:top_k]

    year, severity = question_filters(question)
    structured_rank = [index for index in hybrid_rank if matches_question_filters(documents[index], year, severity)]
    return {
        "vector_only": (top_documents(vector_rank), [], query),
        "hybrid_cpe": (top_documents(hybrid_rank), list(matches.values()), query),
        STRUCTURED_MODE: (top_documents(structured_rank), [], query),
    }


def _unverified_candidates(question, query, documents, records, dense, top_k):
    if not query.product_id or not query.version:
        return []
    year, severity = question_filters(question)
    scoped = (
        index for index, record in enumerate(records)
        if record.product_id == query.product_id
        and matches_question_filters(documents[index], year, severity)
    )
    ranked = sorted(scoped, key=lambda index: -dense[index])[:top_k]
    return [documents[index] for index in ranked if documents[index].payload.get("has_cpe_configurations") is False]


def _attach_model_summary(client, response: dict, question: str, context: str) -> None:
    try:
        summary = client.generate(
            "Summarize the scope and severity of the supplied evidence in one short sentence. "
            "Use only the table. Leave CVE identifiers and source URLs to the structured response.",
            f"{question}\n\n{context}",
        ).strip()
    except Exception as error:
        response["summary_status"] = type(error).__name__
        return
    if not summary or find_cve_ids(summary) or "://" in summary:
        response["summary_status"] = "invalid_summary"
        return
    response["summary_status"] = "generated"
    response["model_summary"] = summary
    response["answer"] = summary + "\n\n" + response["answer"]


def _generation_requests(client, response: dict, generated: bool, attempts_before: int, elapsed: float) -> list[dict]:
    if not generated:
        return []
    if isinstance(client, BenchmarkClient):
        return [dict(attempt) for attempt in client.attempts[attempts_before:]]
    telemetry = getattr(client, "last_generation", None) or {}
    observed = {"latency_seconds": elapsed}
    if telemetry or response.get("raw_answer") is not None or response.get("summary_status") in {"generated", "invalid_summary"}:
        observed["succeeded"] = True
    for field, key in (("input_tokens", "prompt_tokens"), ("output_tokens", "generated_tokens")):
        if type(telemetry.get(key)) is int:
            observed[field] = telemetry[key]
    if "input_tokens" in observed and "output_tokens" in observed:
        observed["total_tokens"] = observed["input_tokens"] + observed["output_tokens"]
    if isinstance(telemetry.get("finish_reason"), str):
        observed["finish_reason"] = telemetry["finish_reason"]
    return [observed]


def main(argv: list[str] | None = None, *, generation_client=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--embedding-path", required=True, type=Path)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--top-k", type=int, default=30)
    parser.add_argument("--context-chars", type=int, default=6000)
    parser.add_argument("--interval", type=float, default=4)
    parser.add_argument("--provider")
    parser.add_argument("--model-stage", choices=("base", "sft", "rl"), help="Optional stage label for this checkpoint")
    parser.add_argument("--modes", nargs="+", choices=MODES, default=LEGACY_MODES)
    parser.add_argument("--skip-summary", action="store_true", help="Run structured answers without LLM summaries")
    parser.add_argument("--show-answers", action="store_true", help="Print the question and final answer in the run log")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    if min(args.top_k, args.context_chars) < 1 or args.interval < 0:
        parser.error("Positive top-k/context budget and a nonnegative interval are required")
    modes = tuple(dict.fromkeys(args.modes))
    if args.skip_summary and modes != (STRUCTURED_MODE,):
        parser.error("--skip-summary requires --modes hybrid_structured")

    settings = replace(get_settings(), product_config_file=args.catalog,
                       llm_provider=args.provider or get_settings().llm_provider)
    client = generation_client if generation_client is not None else BenchmarkClient(settings, args.interval, max_retries=3)
    manifest_path = args.snapshot / "manifest.json"
    manifest = _read(manifest_path)
    for name, digest in manifest["sha256"].items():
        if _digest(args.snapshot / name) != digest:
            raise ValueError(f"Frozen snapshot changed: {name}")
    supplemental = manifest["supplemental_snapshot"]
    if _digest(Path(supplemental["path"])) != supplemental["sha256"]:
        raise ValueError("Frozen supplemental snapshot changed")
    for source in manifest.get("additional_crawls", []):
        for name, digest in source["sha256"].items():
            if _digest(Path(source["path"]) / name) != digest:
                raise ValueError(f"Frozen additional crawl changed: {source['path']}/{name}")

    catalog = get_product_catalog(args.catalog)
    questions = read_jsonl(args.snapshot / "questions.jsonl")
    metadata = {
        "snapshot": args.snapshot.as_posix(), "snapshot_sha256": _digest(manifest_path),
        "catalog_sha256": _digest(args.catalog),
        "provider": settings.llm_provider if generation_client is None else "local",
        "model": client.model_name(),
        "embedding_model": settings.embedding_model, "embedding_revision": args.embedding_path.name,
        "top_k": args.top_k, "context_chars": args.context_chars, "questions": len(questions),
    }
    if modes != LEGACY_MODES:
        metadata["modes"] = list(modes)
    if args.model_stage:
        metadata["model_stage"] = args.model_stage
    if STRUCTURED_MODE in modes:
        metadata["model_summary"] = not args.skip_summary
        if args.skip_summary:
            metadata["provider"] = metadata["model"] = None
    args.out.mkdir(parents=True, exist_ok=args.resume)
    metadata_path = args.out / "manifest.json"
    if args.resume:
        if _read(metadata_path) != metadata:
            raise ValueError("The resumed benchmark must use the same inputs")
    else:
        _write_json(metadata_path, metadata)
    paths = {mode: args.out / f"{mode}.jsonl" for mode in modes}
    results = {mode: read_jsonl(path) if path.exists() else [] for mode, path in paths.items()}
    done = {mode: {row["id"] for row in rows} for mode, rows in results.items()}

    from sentence_transformers import SentenceTransformer

    records, documents = _from_snapshot(args.snapshot, catalog, settings, manifest)
    texts = [result.text for result in documents]
    encoder = SentenceTransformer(str(args.embedding_path), local_files_only=True, device="cpu")
    embeddings = encoder.encode([settings.embedding_document_prefix + text for text in texts], normalize_embeddings=True)
    queries = encoder.encode([settings.embedding_query_prefix + q["request"]["question"] for q in questions],
                             normalize_embeddings=True)
    bm25 = BM25Index(texts)
    chatbot = RAGChatbot(settings, llm=client)
    print(f"Indexed {len(documents)} NVD documents. Running {len(questions)} prompts per mode.", flush=True)
    for question, query_vector in zip(questions, queries, strict=True):
        text = question["request"]["question"]
        dense = embeddings @ query_vector
        rankings = _rank_candidates(text, records, documents, dense, bm25, catalog, args.top_k)
        for mode in modes:
            if question["id"] in done[mode]:
                continue
            if args.show_answers:
                print(f"{mode} {question['id']} | question: {text}", flush=True)
            indexes, decisions, query = rankings[mode]
            selected = [documents[index] for index in indexes]
            attempts_before = len(client.attempts) if isinstance(client, BenchmarkClient) else 0
            if mode == STRUCTURED_MODE:
                unverified = _unverified_candidates(text, query, documents, records, dense, args.top_k)
                context, response = build_structured_version_answer(selected, unverified, query, args.context_chars)
                sources = response["citations"]
                generated = bool(context) and not args.skip_summary and not getattr(client, "stop_reason", None)
                generation_started = time.perf_counter()
                if generated:
                    _attach_model_summary(client, response, text, context)
            else:
                context, sources = format_evidence_context(selected, decisions, max_chars=args.context_chars)
                generation_started = time.perf_counter()
                response = chatbot.answer_with_evidence(text, context, sources)
                generated = bool(sources)
                if stop_reason := getattr(client, "stop_reason", None):
                    raise RuntimeError(stop_reason)
            elapsed = time.perf_counter() - generation_started
            row = {
                "id": question["id"], "case_id": question["case_id"], "question": text,
                "product_id": query.product_id, "version": query.version,
                "ranked_retrieved_cves": list(dict.fromkeys(item.vulnerability_id for item in selected)),
                "prompt_cves": [source["vulnerability_id"] for source in sources],
                "llm_requests": _generation_requests(client, response, generated, attempts_before, elapsed),
                **response,
            }
            if generated and (telemetry := getattr(client, "last_generation", None)):
                row["generation"] = telemetry
            with paths[mode].open("a", encoding="utf-8", newline="\n") as output:
                output.write(json.dumps(row, ensure_ascii=False) + "\n")
            results[mode].append(row)
            print(f"{mode} {len(results[mode])}/{len(questions)} {question['id']} {response['status']}", flush=True)
            if telemetry := row.get("generation"):
                print(f"generation: {json.dumps(telemetry)}", flush=True)
            if args.show_answers:
                print(f"{mode} {question['id']} | answer: {response['answer']}", flush=True)
    answers = read_answers(args.snapshot / "answers.csv")
    reference_records = read_nvd_records(args.snapshot / "nvd-record-index.jsonl")
    reports = {mode: score_qa(answers, reference_records, rows, retrieval_k=args.top_k)
               for mode, rows in results.items()}
    usage = {mode: summarize_generation(rows) for mode, rows in results.items()}
    _write_json(args.out / "report.json", {"manifest": metadata, "modes": reports, "llm_usage": usage})


if __name__ == "__main__":
    main()

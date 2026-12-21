"""Run selected CVE question-answering modes on the same benchmark questions."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from itertools import combinations
from pathlib import Path
from typing import Any

from config.products import get_product_catalog
from config.settings import add_qdrant_arguments, add_ranking_arguments, add_storage_arguments, get_settings
from data_pipeline.cve_catalog import load_catalog, load_catalog_manifest
from data_pipeline.process import load_processed_manifest, resolve_processed_artifact
from evaluation.baselines import Evidence, bm25_context, document_contexts, raw_contexts, raw_snapshot_ids
from evaluation.client import BenchmarkClient
from evaluation.dataset import dataset_quality_report, load_questions, validate_question_runs
from evaluation.metrics import SCORER_VERSION, compare_summaries, extract_cves, infer_status, summarize
from evaluation.performance import format_performance, summarize_performance, write_metrics_csv
from rag.generation.answers import ANSWER_SCHEMA_VERSION, STRUCTURED_ANSWER_INSTRUCTION, parse_answer
from rag.generation.answers import SOURCE_LIST_SEPARATOR
from rag.generation.pipeline import RAG, load_prompts
from rag.generation.client import LLMClient
from rag.retrieval.retriever import Retriever, ranking_metadata


BASELINE_SYSTEM_PROMPT = load_prompts()["baseline_system_prompt"] + (
    " For every supported CVE, include its full source URL in the answer text. "
    "No evidence labels are supplied. Do not invent links."
)
SCORE_KEYS = {
    "llm_only": "baseline",
    "llm_document": "document",
    "llm_raw": "raw",
    "llm_bm25": "bm25",
    "rag": "rag",
}
DEFAULT_MODES = ("llm_only", "rag")
Runner = Callable[[dict[str, Any]], dict[str, Any]]


def _answer_status(answer: str, question_type: str) -> str:
    status = infer_status(answer)
    if status == "answered" and question_type in {"version_inventory", "vulnerability_detail", "semantic"}:
        if extract_cves(answer):
            return "affected"
    return status


def run_baseline(
    item: dict[str, Any], llm: LLMClient, provider: str
) -> dict[str, Any]:
    started = time.perf_counter()
    error = None
    raw_answer = ""
    trace: dict[str, Any] = {}
    try:
        raw_answer = llm.generate(BASELINE_SYSTEM_PROMPT + "\n\n" + STRUCTURED_ANSWER_INSTRUCTION, item["question"], provider)
        parsed = parse_answer(raw_answer)
        answer = parsed.answer
        trace = {
            "verdict": parsed.verdict,
            "asserted_cves": list(parsed.asserted_cves) if parsed.asserted_cves is not None else None,
            "answer_format": "structured" if parsed.structured else "legacy",
            "status_source": "output_validation" if parsed.error else "structured_verdict" if parsed.verdict is not None else "legacy_inference",
            "output_error": parsed.error,
        }
        if parsed.error:
            error = parsed.error
    except Exception as exc:
        answer = ""
        error = str(exc) or type(exc).__name__
    return {
        **item,
        "mode": "llm_only",
        "answer": answer,
        "raw_answer": raw_answer,
        **trace,
        "predicted_status": "error" if error else trace.get("verdict") or _answer_status(answer, item["question_type"]),
        "citations": [{"url": url} for url in dict.fromkeys(
            match.rstrip(".,;:!?)]}") for match in re.findall(r"""https?://[^\s<>"']+""", answer, re.I)
        )],
        "latency_seconds": time.perf_counter() - started,
        "error": error,
    }


def run_rag(
    item: dict[str, Any], rag: RAG, provider: str, top_k: int,
    max_context_chars: int | None = None,
) -> dict[str, Any]:
    options = {"max_context_chars": max_context_chars} if max_context_chars is not None else {}
    return _run_with_evidence(item, "rag", partial(rag.ask, item["question"], provider, top_k, **options))


def run_context_baseline(
    item: dict[str, Any], rag: RAG, provider: str, mode: str,
    evidence: Callable[[dict[str, Any]], Evidence],
) -> dict[str, Any]:
    def answer() -> dict[str, Any]:
        context, sources = evidence(item)
        return rag.answer_with_evidence(item["question"], context, sources, provider)

    return _run_with_evidence(item, mode, answer)


def _run_with_evidence(
    item: dict[str, Any], mode: str, answer_question: Callable[[], dict[str, Any]],
) -> dict[str, Any]:
    started = time.perf_counter()
    error = None
    evidence_cves = []
    trace: dict[str, Any] = {}
    try:
        response = answer_question()
        trace = {
            field: response[field]
            for field in (
                "verdict", "asserted_cves", "affected_cves", "ranked_retrieved_cves",
                "answer_format", "raw_answer", "output_error",
                "model_verdict", "model_asserted_cves", "rejected_cves", "rejected_source_ids",
                "filtered_response", "verdict_source",
            ) if field in response
        }
        answer = response["answer"]
        citations = response["citations"]
        evidence_cves = response.get("retrieved_evidence_cves")
        if evidence_cves is None:
            evidence_cves = [citation["vulnerability_id"] for citation in citations]
        predicted_status = response["status"]
        if predicted_status == "answered":
            if citations:
                answer = answer.rsplit(SOURCE_LIST_SEPARATOR, 1)[0]
            predicted_status = response.get("verdict") or _answer_status(answer, item["question_type"])
        elif predicted_status == "error":
            error = answer or "Generation returned an error."
        trace["status_source"] = (
            "output_validation" if response.get("output_error")
            else "pipeline_status" if response.get("answer_format") == "deterministic"
            else "structured_verdict" if response.get("verdict") is not None
            else "legacy_inference" if response["status"] == "answered"
            else "pipeline_status"
        )
    except Exception as exc:
        answer = ""
        predicted_status = "error"
        citations = []
        error = str(exc) or type(exc).__name__
    return {
        **item,
        "mode": mode,
        "answer": answer,
        **trace,
        "predicted_status": predicted_status,
        "citations": citations,
        ("retrieved_evidence_cves" if mode == "rag" else "document_evidence_cves"): sorted(set(evidence_cves)),
        "latency_seconds": time.perf_counter() - started,
        "error": error,
    }


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file:
        json.dump(payload, file, ensure_ascii=False, indent=2)


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as file:
        for row in rows:
            file.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description=__doc__)
    add_storage_arguments(parser, artifacts=True)
    add_qdrant_arguments(parser)
    add_ranking_arguments(parser)
    parser.add_argument(
        "--dataset",
        type=Path,
        help="Question file (default: ARTIFACTS_DIR/evaluation/questions.jsonl)",
    )
    parser.add_argument(
        "--all-cve-ids",
        type=Path,
        help="Optional global NVD catalog; uses the default snapshot if present",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Parent directory for benchmark runs (default: ARTIFACTS_DIR/evaluation)",
    )
    parser.add_argument(
        "--provider",
        choices=LLMClient.supported_providers,
        type=lambda value: value.strip().lower(),
        default=settings.llm_provider.strip().lower(),
    )
    parser.add_argument("--top-k", type=int, default=settings.top_k)
    parser.add_argument("--model", type=str.strip, help="Override the model for the selected LLM provider")
    parser.add_argument("--limit", type=int, default=os.getenv("EVAL_LIMIT") or None)
    modes_group = parser.add_mutually_exclusive_group()
    modes_group.add_argument("--with-documents", action="store_true", help="Run LLM-only, fixed documents, and RAG")
    modes_group.add_argument("--modes", nargs="+", choices=SCORE_KEYS, help="Run just the selected modes")
    parser.add_argument("--context-max-chars", type=int, help="Shared character limit for evidence blocks")
    parser.add_argument(
        "--request-interval", type=float, default=os.getenv("EVAL_REQUEST_INTERVAL") or None,
        help="Minimum seconds between LLM attempts (default: 6 for Groq, 0 for other providers)",
    )
    parser.add_argument("--max-retries", type=int, default=os.getenv("EVAL_MAX_RETRIES") or 2,
                        help="Retries per transient LLM HTTP error")
    parser.add_argument("--require-reviewed", action="store_true", help="Reject draft questions without reviewed evidence-backed labels")
    parser.add_argument("--stream", action="store_true", help="Print live LLM output during the benchmark")
    args = parser.parse_args()
    settings = settings.with_storage(data_dir=args.data_dir, artifacts_dir=args.artifacts_dir)
    settings = settings.with_qdrant(url=args.qdrant_url, collection=args.qdrant_collection)
    settings = replace(settings, rag_retrieval_mode=args.retrieval_mode or settings.rag_retrieval_mode,
                       rag_reranker=args.reranker or settings.rag_reranker)
    if args.provider not in LLMClient.supported_providers:
        parser.error(f"Unsupported LLM provider: {args.provider}")
    if args.model is not None:
        if not args.model:
            parser.error("--model must be nonempty")
        settings = replace(settings, **{f"{args.provider}_model": args.model})
    if args.top_k < 1 or (args.limit is not None and args.limit < 1):
        parser.error("--top-k and --limit must be positive")
    if args.context_max_chars is not None and args.context_max_chars < 1:
        parser.error("--context-max-chars must be positive")
    requested_modes = args.modes or (("llm_only", "llm_document", "rag") if args.with_documents else DEFAULT_MODES)
    modes = [mode for mode in SCORE_KEYS if mode in requested_modes]
    max_chars = args.context_max_chars or settings.context_max_chars
    interval = args.request_interval
    if interval is None:
        interval = 6.0 if args.provider == "groq" else 0.0
    if not math.isfinite(interval) or interval < 0 or args.max_retries < 0:
        parser.error("--request-interval and --max-retries must be nonnegative and finite")
    provider_keys = {
        "gemini": ("GEMINI_API_KEY", settings.gemini_api_key),
        "groq": ("GROQ_API_KEY", settings.groq_api_key),
        "openai": ("OPENAI_API_KEY", settings.openai_api_key),
    }
    key = provider_keys.get(args.provider)
    if key and not key[1].strip():
        parser.error(f"Set {key[0]} before running the benchmark")

    dataset_path = (args.dataset or settings.evaluation_questions_file).resolve()
    evaluation_dir = settings.evaluation_dir.resolve()
    dataset_reference = (
        dataset_path.relative_to(evaluation_dir).as_posix()
        if dataset_path.is_relative_to(evaluation_dir) else dataset_path.name
    )
    try:
        questions = load_questions(dataset_path, require_reviewed=args.require_reviewed)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.limit is not None:
        questions = questions[:args.limit]
    if not questions:
        parser.error("Evaluation dataset has no questions")
    label_quality = dataset_quality_report(questions)
    if not label_quality.get("reviewed_ready"):
        print("Warning: dataset includes unreviewed labels; automatic scores measure agreement with draft snapshot labels.", flush=True)

    question_products = {item["product_id"] for item in questions}
    processed_manifest = None
    products = []
    snapshot_paths: dict[str, list[Path]] = {"structured": [], "chunks": []}
    raw_runs: dict[str, str] = {}
    evidence_by_mode: dict[str, Callable[[dict[str, Any]], Evidence]] = {}
    try:
        catalog = get_product_catalog(settings.product_config_file)
        if any(mode in modes for mode in ("llm_document", "llm_bm25", "rag")):
            enabled_products = {profile.product_id for profile in catalog.products}
            processed_manifest = load_processed_manifest(settings)
            products = [row for row in processed_manifest["products"] if row["product_id"] in enabled_products]
            validate_question_runs(questions, {"products": products}, settings.data_source)
            snapshot_paths["chunks"] = [resolve_processed_artifact(settings, row, "chunks") for row in products]
            if "rag" in modes:
                snapshot_paths["structured"] = [resolve_processed_artifact(settings, row, "structured") for row in products]
        retriever = Retriever(settings, snapshot_paths=snapshot_paths)
        if "llm_document" in modes:
            documents = document_contexts(retriever, question_products, max_chars)
            evidence_by_mode["llm_document"] = lambda item: documents[item["product_id"]]
        if "llm_raw" in modes:
            raw_runs = raw_snapshot_ids(questions, products, settings.data_source)
            raw_documents = raw_contexts(settings, catalog, raw_runs, max_chars)
            evidence_by_mode["llm_raw"] = lambda item: raw_documents[item["product_id"]]
        if "llm_bm25" in modes:
            evidence_by_mode["llm_bm25"] = lambda item: bm25_context(retriever, item["question"], args.top_k, max_chars)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    catalog_path = args.all_cve_ids
    if catalog_path is None and settings.all_cve_ids_file.is_file():
        catalog_path = settings.all_cve_ids_file
    known_cves = load_catalog(catalog_path) if catalog_path is not None else None
    catalog_manifest = load_catalog_manifest(catalog_path) if catalog_path is not None else None
    llm = BenchmarkClient(settings, interval, args.max_retries)
    if args.stream:
        llm.on_chunk = lambda text: print(text, end="", flush=True)
    rag = RAG(settings=settings, llm=llm, retriever=retriever)
    available_runners: dict[str, Runner] = {
        "llm_only": partial(run_baseline, llm=llm, provider=args.provider),
        "rag": partial(run_rag, rag=rag, provider=args.provider, top_k=args.top_k, max_context_chars=max_chars),
    }
    available_runners.update({
        mode: partial(run_context_baseline, rag=rag, provider=args.provider, mode=mode, evidence=evidence)
        for mode, evidence in evidence_by_mode.items()
    })
    runners = {mode: available_runners[mode] for mode in modes}
    started_at = datetime.now(UTC)
    run_dir = (args.output_dir or settings.evaluation_dir) / started_at.strftime("%Y%m%dT%H%M%S.%fZ")
    run_dir.mkdir(parents=True, exist_ok=False)
    metadata = {
        "created_at": started_at.isoformat(),
        "scorer_version": SCORER_VERSION,
        "answer_schema_version": ANSWER_SCHEMA_VERSION,
        "label_quality": label_quality,
        "require_reviewed": args.require_reviewed,
        "automatic_score_scope": "CVE sets, verdicts and expected URL overlap; factual content and source support require separate review",
        "non_version_verdict_semantics": "affected denotes a supported CVE list or description, not deployment applicability",
        "provider": args.provider,
        "model": llm.model_name(args.provider),
        "modes": modes,
        "retrieval_mode": settings.rag_retrieval_mode,
        "structured_ranking": ranking_metadata(settings) if settings.rag_retrieval_mode == "hybrid_structured" else None,
        "scope_model": settings.rag_scope_model or None,
        "top_k": args.top_k,
        "context_max_chars": max_chars,
        "dataset": dataset_reference,
        "target_questions": len(questions),
        "request_interval_seconds": interval,
        "max_retries": args.max_retries,
        "stream": args.stream,
        "measure_ttft": True,
        "embedding_provider": settings.embedding_provider,
        "embedding_model": settings.embedding_model,
        "embedding_device": (settings.embedding_device or "auto") if settings.embedding_provider == "local" else None,
        "embedding_dimensions": settings.embedding_dimensions,
        "embedding_query_prefix": settings.embedding_query_prefix,
        "qdrant_collection": settings.qdrant_collection,
        "min_score": settings.min_score,
        "default_product_id": settings.default_product_id,
        "corpus_products": sorted({row["product_id"] for row in products} | raw_runs.keys()),
        "nvd_catalog": catalog_manifest,
        "processed_manifest": processed_manifest,
    }
    if "llm_document" in modes:
        metadata["document_selection"] = "product_prefix_in_snapshot_order"
    if "llm_raw" in modes:
        metadata["raw_selection"] = "whole_nvd_records_in_cve_id_order"
        metadata["raw_runs"] = raw_runs
    write_json(run_dir / "run.json", metadata)
    write_jsonl(run_dir / "questions.jsonl", questions)
    if catalog_manifest is not None:
        write_json(run_dir / "nvd_catalog_manifest.json", catalog_manifest)
    if processed_manifest is not None:
        write_json(run_dir / "processed_manifest.json", processed_manifest)
    print(f"Evaluation artifacts: {run_dir}", flush=True)
    return run_benchmark(questions, known_cves, llm, run_dir, metadata, runners)


def run_benchmark(
    questions: list[dict[str, Any]],
    known_cves: set[str] | None,
    llm: BenchmarkClient,
    run_dir: Path,
    metadata: dict[str, Any],
    runners: dict[str, Runner],
) -> int:
    paths = {mode: run_dir / f"{mode}_results.jsonl" for mode in runners}
    for path in paths.values():
        path.touch()
    results: dict[str, list[dict[str, Any]]] = {mode: [] for mode in paths}
    interrupted = False
    started = time.monotonic()
    try:
        for index, item in enumerate(questions, 1):
            for mode, runner in runners.items():
                if llm.stop_reason:
                    break
                print(f"[{index}/{len(questions)}] {item['id']} - {mode}", flush=True)
                waited_before = llm.wait_seconds
                llm.attempts = []
                question_started = time.perf_counter()
                if metadata["stream"]:
                    print("LLM draft (streaming; final validation follows):", flush=True)
                try:
                    row = runner(item)
                except KeyboardInterrupt:
                    if not llm.attempts:
                        raise
                    # Preserve already attempted calls and any provider usage
                    # even when the question is interrupted before returning.
                    interrupted = True
                    row = {
                        **item, "mode": mode, "answer": "", "predicted_status": "error",
                        "citations": [], "error": "Interrupted",
                        "latency_seconds": time.perf_counter() - question_started,
                    }
                row["llm_requests"] = llm.attempts
                row["latency_seconds"] = max(
                    0.0, row["latency_seconds"] - (llm.wait_seconds - waited_before)
                )
                with paths[mode].open("a", encoding="utf-8", newline="\n") as file:
                    file.write(json.dumps(row, ensure_ascii=False) + "\n")
                results[mode].append(row)
                if metadata["stream"]:
                    print(f"\nFinal result [{row['predicted_status']}]:\n{row['answer'] or row['error']}", flush=True)
                if interrupted:
                    raise KeyboardInterrupt
            if llm.stop_reason:
                break
    except KeyboardInterrupt:
        interrupted = True
    finally:
        pairs = list(zip(*results.values()))
        scored = [rows for rows in pairs if all(row["error"] is None for row in rows)]
        failures = {
            mode: sum(row["error"] is not None for row in rows)
            for mode, rows in results.items()
        }
        summaries = {
            SCORE_KEYS[mode]: summarize((rows[index] for rows in scored), known_cves) if scored else None
            for index, mode in enumerate(results)
        }
        completed = len(scored) == len(questions)
        report = {
            **metadata,
            "scorer_version": SCORER_VERSION,
            "paired_questions": len(pairs),
            "all_attempted_pairs": {
                SCORE_KEYS[mode]: summarize((rows[index] for rows in pairs), known_cves)
                for index, mode in enumerate(results)
            } if pairs else {},
            "scored_questions": len(scored),
            "failed_responses": failures,
            "attempted_questions": {mode: len(rows) for mode, rows in results.items()},
            "filtered_responses": {
                mode: sum(bool(row.get("output_error") in {"unsupported_identifier_or_citation", "version_verdict_conflict"} or row.get("filtered_response")) for row in rows)
                for mode, rows in results.items()
            },
            "completed": completed,
            "stop_reason": "Interrupted" if interrupted else llm.stop_reason,
            "llm_wait_seconds": llm.wait_seconds,
            "llm_usage": {mode: summarize_performance(rows) for mode, rows in results.items()},
            "wall_seconds": time.monotonic() - started,
            **summaries,
        }
        for left, right in combinations(summaries, 2):
            report[f"{right}_minus_{left}"] = compare_summaries(summaries[left], summaries[right]) if scored else None
        write_json(run_dir / "summary.json", report)
        write_metrics_csv(run_dir / "metrics.csv", report, SCORE_KEYS)
        print("Main metrics: answer quality and LLM efficiency (summary.json / metrics.csv).", flush=True)
        for mode, usage in report["llm_usage"].items():
            print(
                f"LLM efficiency [{mode}]: tokens={format_performance(usage, 'total_tokens')}, "
                f"mean latency={format_performance(usage, 'average_request_latency_seconds')}, "
                f"mean TTFT={format_performance(usage, 'average_ttft_seconds')}, "
                f"mean TPOT={format_performance(usage, 'average_tpot_seconds')}, "
                f"failed attempts={format_performance(usage, 'failed_attempts')}/{usage['attempts']}",
                flush=True,
            )
        print(f"Scored {len(scored)}/{len(questions)} pairs. Summary: {run_dir / 'summary.json'}", flush=True)
    if interrupted:
        return 130
    return 0 if completed else 1


if __name__ == "__main__":
    raise SystemExit(main())


"""Benchmark the production RAG entry point with independent frozen NVD inputs."""

from __future__ import annotations

import argparse
import json
import time
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from qdrant_client import QdrantClient

from config.settings import DEFAULT_PRODUCT_CONFIG, ChunkOptions, add_ranking_arguments, get_settings, resolve_app_file
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.product_kb import process_product_snapshot
from evaluation.client import BenchmarkClient
from evaluation.lab_dataset import read_jsonl
from evaluation.llm_metrics import summarize_generation
from evaluation.performance import PROVIDER_TIMING_FIELDS
from evaluation.qa_rubric import VERSION_SOURCE_REVIEW, apply_version_source_review, read_answers, read_nvd_records, score_qa
from rag.generation.pipeline import RAG
from rag.retrieval.retriever import Retriever, ranking_metadata


STRUCTURED_MODE = "hybrid_structured"
MODES = ("vector_only", "hybrid_cpe", STRUCTURED_MODE)
DEFAULT_CATALOG = DEFAULT_PRODUCT_CONFIG


def _read(path: Path) -> dict:
    return json.loads(path.read_bytes())


def _digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class _TimedGeneration:
    """Keep local generation timing distinct from the total ask() latency."""

    def __init__(self, client) -> None:
        self.client = client
        self.requests: list[dict] = []

    def generate(self, system: str, user: str, provider: str | None = None) -> str:
        started = time.perf_counter()
        succeeded = False
        try:
            answer = self.client.generate(system, user, provider)
            succeeded = True
            return answer
        finally:
            attempt = {"latency_seconds": time.perf_counter() - started, "succeeded": succeeded}
            if succeeded:
                telemetry = getattr(self.client, "last_generation", None) or {}
                for field, key in (("input_tokens", "prompt_tokens"), ("output_tokens", "generated_tokens")):
                    if type(telemetry.get(key)) is int:
                        attempt[field] = telemetry[key]
                for key in ("finish_reason", "ttft_seconds", *PROVIDER_TIMING_FIELDS):
                    if telemetry.get(key) is not None:
                        attempt[key] = telemetry[key]
                if "input_tokens" in attempt and "output_tokens" in attempt:
                    attempt["total_tokens"] = attempt["input_tokens"] + attempt["output_tokens"]
            self.requests.append(attempt)


def main(argv: list[str] | None = None, *, generation_client=None) -> None:
    defaults = get_settings()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kb", required=True, type=Path)
    parser.add_argument("--snapshot", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--embedding-path", required=True, type=Path)
    parser.add_argument("--embedding-device", type=str.lower, help="Override EMBEDDING_DEVICE for the local model")
    parser.add_argument("--catalog", type=Path, default=defaults.product_config_file)
    add_ranking_arguments(parser, include_mode=False)
    parser.add_argument("--top-k", type=int, default=defaults.top_k)
    parser.add_argument("--context-chars", type=int, default=defaults.context_max_chars)
    parser.add_argument("--interval", type=float, default=4)
    parser.add_argument("--provider")
    parser.add_argument("--model-stage", choices=("base", "sft", "rl"), help="Optional stage label for this checkpoint")
    parser.add_argument("--modes", nargs="+", choices=MODES, default=MODES)
    parser.add_argument("--skip-summary", action="store_true", help="Run structured answers without LLM summaries")
    parser.add_argument("--compact-version-list", action="store_true", help="Generate only source labels for version lists")
    parser.add_argument("--show-answers", action="store_true", help="Print the question and final answer in the run log")
    parser.add_argument("--questions", type=Path, help="Optional held-out prompts for the same frozen cases")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    if min(args.top_k, args.context_chars) < 1 or args.interval < 0:
        parser.error("Positive top-k/context budget and a nonnegative interval are required")
    modes = tuple(dict.fromkeys(args.modes))
    if args.skip_summary and modes != (STRUCTURED_MODE,):
        parser.error("--skip-summary requires --modes hybrid_structured")
    if args.compact_version_list and modes != ("hybrid_cpe",):
        parser.error("--compact-version-list requires --modes hybrid_cpe")

    args.embedding_path = args.embedding_path.resolve(strict=True)
    args.catalog = resolve_app_file(args.catalog.resolve())
    defaults = replace(defaults, rag_reranker=args.reranker or defaults.rag_reranker)
    chunking = defaults.resolve_chunking()
    settings = replace(defaults, product_config_file=args.catalog, embedding_provider="local",
                       embedding_model=str(args.embedding_path),
                       embedding_device=args.embedding_device if args.embedding_device is not None else defaults.embedding_device,
                       chunking=chunking,
                       top_k=args.top_k, context_max_chars=args.context_chars, min_score=0,
                       qdrant_collection="frozen-product-kb",
                       llm_provider=args.provider or defaults.llm_provider)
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

    questions_path = args.questions or args.snapshot / "questions.jsonl"
    questions = read_jsonl(questions_path)
    if not questions:
        parser.error("At least one question is required")
    answers = apply_version_source_review(read_answers(args.snapshot / "answers.csv"),
                                          json.loads(VERSION_SOURCE_REVIEW.read_bytes()))
    base_cases = {row["case_id"]: row["answer_case_sha256"] for row in read_jsonl(args.snapshot / "questions.jsonl")}
    if len({row["id"] for row in questions}) != len(questions) or any(
        base_cases.get(row["case_id"], "") != row["answer_case_sha256"] for row in questions
    ):
        parser.error("Questions must have unique IDs and refer to the frozen case definitions")
    metadata = {
        "snapshot": args.snapshot.as_posix(), "snapshot_sha256": _digest(manifest_path),
        "catalog_sha256": _digest(args.catalog),
        "kb": args.kb.as_posix(), "kb_sha256": _digest(args.kb / "manifest.json"),
        "question_set_sha256": _digest(questions_path),
        "version_source_review_sha256": _digest(VERSION_SOURCE_REVIEW),
        "entry_point": "RAG.ask", "vector_store": "Qdrant local",
        "embedding_device": settings.embedding_device, "modes": list(modes),
        "provider": settings.llm_provider if generation_client is None else "local",
        "model": client.model_name(),
        "embedding_model": args.embedding_path.parent.parent.name, "embedding_revision": args.embedding_path.name,
        "chunking": chunking.to_manifest(),
        "top_k": args.top_k, "context_chars": args.context_chars, "questions": len(questions),
    }
    if args.model_stage:
        metadata["model_stage"] = args.model_stage
    if args.compact_version_list:
        metadata["version_list_output"] = "source_labels"
    if STRUCTURED_MODE in modes:
        metadata["structured_ranking"] = ranking_metadata(settings)
        metadata["model_summary"] = not args.skip_summary
        if args.skip_summary:
            metadata["provider"] = metadata["model"] = None
    if args.out.resolve().is_relative_to(args.kb.resolve()) or args.out.resolve().is_relative_to(args.snapshot.resolve()):
        parser.error("The output must be outside the frozen input snapshots")
    args.out.mkdir(parents=True, exist_ok=args.resume)
    metadata_path = args.out / "manifest.json"
    if args.resume:
        previous = _read(metadata_path)
        previous.pop("measure_ttft", None)
        previous.setdefault("chunking", ChunkOptions().to_manifest())
        if previous.get("entry_point") == "RAGChatbot.ask":
            previous["entry_point"] = "RAG.ask"
        if previous != metadata:
            raise ValueError("The resumed benchmark must use the same inputs")
    else:
        _write_json(metadata_path, metadata)
    paths = {mode: args.out / f"{mode}.jsonl" for mode in modes}
    results = {mode: read_jsonl(path) if path.exists() else [] for mode, path in paths.items()}
    done = {mode: {row["id"] for row in rows} for mode, rows in results.items()}

    with TemporaryDirectory(prefix="version-benchmark-", dir=args.out) as work:
        settings = replace(settings, processed_data_dir=Path(work))
        products = process_product_snapshot(args.kb, settings)
        store = QdrantClient(":memory:")
        try:
            prepared = prepare_index_input(settings.chunks_data_dir, settings)
            points = push_index_input(prepared, settings, client=store)
            print(f"Indexed {sum(row['record_count'] for row in products)} records and {points} chunks in Qdrant.", flush=True)
            shared_retriever = Retriever(settings, client=store)
            encoder = shared_retriever.embedding_model
            measured_client = client if isinstance(client, BenchmarkClient) else _TimedGeneration(client)
            attempts = measured_client.attempts if isinstance(client, BenchmarkClient) else measured_client.requests
            pipelines = {}
            for mode in modes:
                configured = replace(settings, rag_retrieval_mode=mode)
                retriever = Retriever(configured, client=store, embedding_model=encoder)
                pipelines[mode] = RAG(configured, retriever=retriever, llm=measured_client,
                                           summarize_structured=not args.skip_summary,
                                           compact_version_list=args.compact_version_list)
            for question in questions:
                text = question["request"]["question"]
                for mode, rag in pipelines.items():
                    if question["id"] in done[mode]:
                        continue
                    if args.show_answers:
                        print(f"{mode} {question['id']} | question: {text}", flush=True)
                    attempts_before = len(attempts)
                    started = time.perf_counter()
                    response = rag.ask(text)
                    elapsed = time.perf_counter() - started
                    requests = [dict(attempt) for attempt in attempts[attempts_before:]]
                    row = {
                        "id": question["id"], "case_id": question["case_id"], "question": text,
                        **response,
                        "prompt_cves": response.get("prompt_cves", []) if requests else [],
                        "latency_seconds": elapsed,
                        "llm_requests": requests,
                    }
                    if requests and requests[-1].get("succeeded") and (telemetry := getattr(client, "last_generation", None)):
                        row["generation"] = telemetry
                    with paths[mode].open("a", encoding="utf-8", newline="\n") as output:
                        output.write(json.dumps(row, ensure_ascii=False) + "\n")
                    results[mode].append(row)
                    output_error = response.get("output_error")
                    detail = f" ({output_error})" if output_error else ""
                    print(f"{mode} {len(results[mode])}/{len(questions)} {question['id']} {response['status']}{detail}", flush=True)
                    if requests:
                        print(f"generation: {json.dumps(requests)}", flush=True)
                    if args.show_answers:
                        print(f"{mode} {question['id']} | answer: {response['answer']}", flush=True)
                    if stop_reason := getattr(client, "stop_reason", None):
                        raise RuntimeError(stop_reason)
        finally:
            store.close()

    reference_records = read_nvd_records(args.snapshot / "nvd-record-index.jsonl")
    reports = {mode: score_qa(answers, reference_records, rows, retrieval_k=args.top_k)
               for mode, rows in results.items()}
    usage = {mode: summarize_generation(rows) for mode, rows in results.items()}
    _write_json(args.out / "report.json", {"manifest": metadata, "modes": reports, "llm_usage": usage})


if __name__ == "__main__":
    main()

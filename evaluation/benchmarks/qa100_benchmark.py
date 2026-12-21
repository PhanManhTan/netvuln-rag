"""Run the reviewed QA100 suite through the production RAG pipeline and a local Qdrant index."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from qdrant_client import QdrantClient

from collector.mock_inventory import build_mock_inventory
from config.settings import add_ranking_arguments, get_settings, resolve_app_file
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.product_kb import process_product_snapshot
from evaluation.client import BenchmarkClient
from evaluation.lab_dataset import read_jsonl
from evaluation.llm_metrics import summarize_generation
from evaluation.qa100_rubric import score_qa100
from evaluation.system_benchmark import PromptProbe
from evaluation.version_benchmark import MODES, _TimedGeneration
from rag.generation.pipeline import RAG
from rag.retrieval.retriever import Retriever, ranking_metadata


def _describe_run(args: argparse.Namespace, case_count: int, question_count: int, fixtures: dict, model: str | None) -> dict:
    paths = {
        "answers": args.dataset / "answers.jsonl", "questions": args.dataset / "questions.jsonl",
        "catalog": args.catalog, "kb_manifest": args.kb / "manifest.json",
        **{f"fixture:{name}": args.fixtures / f"{name}.json" for name in fixtures},
    }
    return {
        "entry_point": "RAG.ask", "mode": args.mode, "model": model,
        "cases": case_count, "questions": question_count, "top_k": args.top_k, "context_chars": args.context_chars,
        "embedding_revision": args.embedding_path.name, "vector_store": "Qdrant local in memory",
        "inventory": "simulated collector snapshots refreshed per request",
        "probe_only": args.probe_only,
        "inputs_sha256": {name: sha256(path.read_bytes()).hexdigest() for name, path in paths.items()},
    }


def main(argv: list[str] | None = None, *, generation_client=None) -> None:
    defaults = get_settings()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("data/curated/qa100-v3"))
    parser.add_argument("--fixtures", type=Path, default=Path("data/curated/qa100-v2/fixtures"))
    parser.add_argument("--kb", type=Path, default=Path("data/reference/nvd/product-kb/2026-12-11"))
    parser.add_argument("--catalog", type=Path, default=defaults.product_config_file)
    parser.add_argument("--embedding-path", type=Path, required=True)
    parser.add_argument("--embedding-device", type=str.lower, help="Override EMBEDDING_DEVICE for the local model")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--mode", choices=MODES, default=defaults.rag_retrieval_mode)
    add_ranking_arguments(parser, include_mode=False)
    parser.add_argument("--top-k", type=int, default=defaults.top_k)
    parser.add_argument("--context-chars", type=int, default=defaults.context_max_chars)
    parser.add_argument("--probe-only", action="store_true", help="Exercise retrieval and inventory without a real model")
    parser.add_argument("--show-answers", action="store_true")
    args = parser.parse_args(argv)
    if min(args.top_k, args.context_chars) < 1 or (args.probe_only and generation_client is not None):
        parser.error("Use positive top-k and context budgets and select one generation client")
    args.embedding_path = args.embedding_path.resolve(strict=True)
    args.catalog = resolve_app_file(args.catalog.resolve())

    gold = read_jsonl(args.dataset / "answers.jsonl")
    questions = read_jsonl(args.dataset / "questions.jsonl")
    if not questions or {row["case_id"] for row in questions} != {row["case_id"] for row in gold}:
        raise ValueError("QA cohort must have questions for every gold case")
    score_qa100(gold, questions, [])
    cases = {row["case_id"]: row for row in gold}
    fixtures = {}
    for row in questions:
        name = row.get("fixture")
        if name != cases[row["case_id"]].get("fixture"):
            raise ValueError(f"Fixture differs from the pinned gold case: {row['id']}")
        if name not in (None, "endpoint_error") and name not in fixtures:
            fixtures[name] = json.loads((args.fixtures / f"{name}.json").read_bytes())
            build_mock_inventory(fixtures[name])

    defaults = replace(defaults, rag_reranker=args.reranker or defaults.rag_reranker)
    chunking = defaults.resolve_chunking()
    settings = replace(
        defaults, product_config_file=args.catalog, rag_retrieval_mode=args.mode, top_k=args.top_k,
        context_max_chars=args.context_chars, min_score=0, qdrant_collection="qa100-product-kb",
        embedding_provider="local", embedding_model=str(args.embedding_path),
        embedding_device=args.embedding_device if args.embedding_device is not None else defaults.embedding_device,
        chunking=chunking,
        collector_url="", collector_snapshot_file=None,
    )
    args.out.mkdir(parents=True, exist_ok=False)
    if generation_client is not None:
        llm = generation_client
    elif args.probe_only:
        llm = PromptProbe()
    else:
        llm = BenchmarkClient(settings, request_interval=0, max_retries=0)
    if isinstance(llm, BenchmarkClient):
        recorded, attempts = llm, llm.attempts
    else:
        recorded = _TimedGeneration(llm)
        attempts = recorded.requests
    manifest = _describe_run(args, len(gold), len(questions), fixtures, None if args.probe_only else llm.model_name())
    if args.mode == "hybrid_structured":
        manifest["structured_ranking"] = ranking_metadata(settings)
    manifest["chunking"] = chunking.to_manifest()
    manifest["embedding_device"] = settings.embedding_device
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    results = []
    with TemporaryDirectory(prefix="qa100-", dir=args.out.resolve()) as temp, closing(QdrantClient(":memory:")) as qdrant:
        work = Path(temp)
        settings = replace(settings, processed_data_dir=work / "processed")
        products = process_product_snapshot(args.kb, settings)
        index = prepare_index_input(settings.chunks_data_dir, settings)
        points = push_index_input(index, settings, client=qdrant)
        print(f"Indexed {sum(product['record_count'] for product in products)} NVD records and {points} chunks locally.", flush=True)
        snapshots = work / "inventory.json"
        retriever = Retriever(settings, client=qdrant)
        direct = RAG(settings, retriever=retriever, llm=recorded)
        collector = RAG(replace(settings, collector_snapshot_file=snapshots), retriever=retriever, llm=recorded)
        with (args.out / "results.jsonl").open("x", encoding="utf-8", newline="\n") as target:
            for number, question in enumerate(questions, 1):
                name = question.get("fixture")
                rag = direct if name is None else collector
                if name is not None:
                    payload = "null" if name == "endpoint_error" else build_mock_inventory(fixtures[name]).model_dump_json()
                    snapshots.write_text(payload, encoding="utf-8")
                text = question["request"]["question"]
                if args.show_answers:
                    print(f"[{number}/{len(questions)}] {question['id']} | question: {text}", flush=True)
                start = perf_counter()
                request_count = len(attempts)
                try:
                    response = rag.ask(**question["request"])
                except Exception as exc:
                    response = {"status": "error", "pipeline_error": type(exc).__name__}
                row = {"id": question["id"], "case_id": question["case_id"], "question": text, "fixture": name,
                       "response": response, "llm_requests": attempts[request_count:],
                       "latency_seconds": perf_counter() - start}
                results.append(row)
                target.write(json.dumps(row, ensure_ascii=False) + "\n")
                target.flush()
                print(f"[{number}/{len(questions)}] {question['id']} | status: {response.get('status')}", flush=True)
                if args.show_answers and response.get("answer"):
                    print(response["answer"], flush=True)
    report = {
        "manifest": manifest, **score_qa100(gold, questions, results),
        "pipeline_statuses": dict(Counter(row["response"].get("status", "missing") for row in results)),
        "llm_usage": summarize_generation(results),
    }
    (args.out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("by_evidence_scope", "pipeline_statuses", "llm_usage")}, indent=2), flush=True)


if __name__ == "__main__":
    main()

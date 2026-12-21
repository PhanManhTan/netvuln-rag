"""Evaluate the frozen English questions against a processed NVD snapshot."""

import argparse
from dataclasses import replace
from pathlib import Path
import json

from config.settings import get_settings
from data_pipeline.process import processed_snapshot_paths
from evaluation.benchmarks import retrieval_benchmark as chunks
from evaluation.benchmarks import retrieval_ranking_comparison as ranking
from rag.retrieval.retriever import Retriever

CASES = Path("data/benchmarks/retrieval-en")


def cases(name):
    return [json.loads(line) for line in (CASES / name).read_text(encoding="utf-8").splitlines()]


def semantic(settings, args):
    documents = ranking.collapse_source_repetitions([
        c for c in chunks.read_chunks(processed_snapshot_paths(settings)["chunks"]) if c.section == "overview"
    ])
    questions = cases("semantic_cases.jsonl")
    for q in questions:
        matched = set().union(*(ranking.anchor_hits(d, q["gold"]) for d in documents if d.product_id == q["product_id"]))
        if matched != set(q["gold"]):
            raise ValueError(f"Missing evidence for {q['id']}")
        # The shared evaluator also computes rewrite variants. Exclude them from the comparison.
        q["plain_rewrite"] = q["context_rewrite"] = q["query"]
    texts = {"documents": [d.text for d in documents], "queries": [q["query"] for q in questions]}
    vectors = {
        name: ranking.embedding_vectors(name, ranking.ENCODERS[name], args.cache, texts, args.batch_size,
                                        args.out / "checkpoints")
        for name in ("BGE-M3", "MiniLM")
    }
    corpora = {"token128": documents}
    pools, rows = ranking.rank_first_stage(corpora, questions, vectors, 30)
    rows = [r for r in rows if "rewrite" not in r["method"]]
    chunks.write_json(args.out / "semantic.json", ranking.summarize(rows))
    rows.extend(ranking.compare_rankers(args, args.cache, corpora, questions, pools,
                                        [("token128", "MiniLM RRF"), ("token128", "BGE-M3 RRF")]))
    chunks.write_jsonl(args.out / "semantic_hits.jsonl", rows)
    chunks.write_json(args.out / "semantic.json", ranking.summarize(rows))


def online(settings, args):
    from qdrant_client import QdrantClient
    from sentence_transformers import SentenceTransformer

    if not args.collection:
        raise ValueError("Provide the collection name explicitly")
    model, revision, _, _ = ranking.ENCODERS["MiniLM"]
    folder = ranking.locate_model(model, revision, args.cache)
    encoder = SentenceTransformer(str(folder), local_files_only=True, device="cpu")
    questions = cases("chunk_cases.jsonl")
    settings = replace(settings, qdrant_collection=args.collection, embedding_provider="local", embedding_model=model,
                       embedding_query_prefix="", embedding_document_prefix="", min_score=0, rag_retrieval_mode="default")
    client = QdrantClient(url=settings.qdrant_url, api_key=settings.qdrant_api_key, timeout=60)
    try:
        retriever = Retriever(settings, client=client, embedding_model=encoder)
        if questions != [q for q in chunks.make_questions(retriever.chunks, 539, 2) if q["language"] == "en"]:
            raise ValueError("The snapshot does not reproduce the frozen chunk labels")
        remote = {}
        offset = None
        while True:
            points, offset = client.scroll(collection_name=args.collection, limit=256, offset=offset,
                                           with_payload=["chunk_id", "content_hash", "embedding_model"], with_vectors=False)
            for point in points:
                payload = point.payload
                remote[payload["chunk_id"]] = (payload["content_hash"], payload["embedding_model"])
            if offset is None:
                break
        count = client.count(collection_name=args.collection, exact=True).count
        if count != len(retriever.chunks) or remote != {c.chunk_id: (c.content_hash, model) for c in retriever.chunks}:
            raise ValueError("Local and remote snapshots differ")
        rows = chunks.score_queries(questions, retriever, include_default=True)
    finally:
        client.close()
    chunks.write_jsonl(args.out / "online_hits.jsonl", rows)
    report = {"collection": args.collection, "verified_points": count, "scores": {}}
    for mode in sorted({r["mode"] for r in rows}):
        group = [r for r in rows if r["mode"] == mode]
        report["scores"][mode] = {"all": chunks.summarize(group)}
        for kind in sorted({r["type"] for r in group}):
            report["scores"][mode][kind] = chunks.summarize([r for r in group if r["type"] == kind])
    chunks.write_json(args.out / "online.json", report)


if __name__ == "__main__":
    import torch

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment", choices=("semantic", "online"))
    parser.add_argument("--processed", type=Path, required=True)
    parser.add_argument("--cache", type=Path, action="append", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--collection")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    args.batch_size, args.rerank_top, args.rerankers, args.allow_missing = 12, 10, ["mMiniLM"], False
    torch.set_num_threads(4)
    settings = replace(get_settings(), processed_data_dir=args.processed.resolve(),
                       product_config_file=Path("src/config/products.version-gold.json"))
    (semantic if args.experiment == "semantic" else online)(settings, args)

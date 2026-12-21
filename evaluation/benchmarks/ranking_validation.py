"""Exploratory cutoff sensitivity with a paired cross-encoder comparison."""

import argparse
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from huggingface_hub import snapshot_download
from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer

from config.settings import DEFAULT_PRODUCT_CONFIG, ChunkOptions, Settings
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.product_kb import process_product_snapshot
from evaluation.retrieval_benchmark import write_json, write_jsonl
from evaluation.retrieval_validation import (
    ENCODERS, KB, aggregate, evidence_score, membership_score, semantic_questions, version_questions,
)
from rag.retrieval.retriever import Retriever, _in_query_scope, _rerank_verified, ranking_metadata


POOLS = (5, 10, 20, 30, 50)
WIDE = (*POOLS, 75, 100, 150)


def paired(engine, query, product):
    """Score each unique chunk once. Each before/after pair uses identical candidate IDs."""
    candidates = {k: engine._hybrid_search(query, k, product) for k in POOLS}
    unique = {hit.point_id: hit for hits in candidates.values() for hit in hits}
    ranked = _rerank_verified(query, list(unique.values()), engine.settings)
    score = {hit.point_id: hit.payload["rerank_score"] for hit in ranked}
    for k, hits in candidates.items():
        reranked = sorted(hits, key=lambda hit: score[hit.point_id], reverse=True)
        yield k, hits[:5], reranked[:5]


def sweep(engine, variant, split, semantic):
    results = []
    for q in semantic:
        if q["split"] != split:
            continue
        for k, before, after in paired(engine, q["query"], q["product_id"]):
            for method, hits in (("Hybrid", before), ("Hybrid + CE", after)):
                results.append(dict(variant=variant, split=split, task="semantic", id=q["id"], case=q["case"],
                                    k=k, method=method, **evidence_score(hits, q["gold"])))
    for q, gold in version_questions(split):
        query = engine.parse(q["request"]["question"], use_default_product=False)
        allowed = {cve for (product, cve), record in engine.records.items()
                   if product == query.product_id and _in_query_scope(record, query)}
        for k in WIDE:
            hits = engine._hybrid_search(query.original, k, query.product_id, allowed_cves=allowed)
            results.append(dict(variant=variant, split=split, task="version", id=q["id"], case=q["case_id"],
                                method="Hybrid", k=k, **membership_score(hits, gold)))
    return results


def recommend(summary):
    """Prefer the smallest pool within one percentage point of peak dev reranked recall at five."""
    eligible = [r for r in summary if r["task"] == "semantic" and r["split"] == "dev"
                and r["method"] == "Hybrid + CE"]
    best = max(r["recall"] for r in eligible)
    return min((r for r in eligible if r["recall"] >= best - .01),
               key=lambda r: (r["k"], -r["mrr"], r["variant"]))


def run(output):
    output.mkdir(parents=True, exist_ok=False)
    name, revision, _, _ = ENCODERS["MiniLM"]
    model = snapshot_download(name, revision=revision,
                              ignore_patterns=["onnx/*", "openvino/*", "*.h5", "*.ot", "tf_model.*"])
    encoder = SentenceTransformer(model)
    semantic = semantic_questions()
    results = []
    with TemporaryDirectory() as tmp, closing(QdrantClient(":memory:")) as db:
        engines = {}
        for view in ("all", "overview"):
            variant = view + "-128"
            settings = Settings(product_config_file=DEFAULT_PRODUCT_CONFIG, processed_data_dir=Path(tmp) / variant,
                                embedding_model=model, embedding_provider="local", min_score=0,
                                embedding_query_prefix="", embedding_document_prefix="", qdrant_collection=variant,
                                rag_reranker="cross_encoder", rag_retrieval_mode="hybrid_structured",
                                collector_url="", collector_snapshot_file=None, chunking=ChunkOptions(
                                    max_tokens=128, sections=None if view == "all" else ("overview",)))
            process_product_snapshot(KB, settings)
            index = prepare_index_input(settings.chunks_data_dir, settings)
            push_index_input(index, settings, client=db, require_new_collection=True)
            engines[variant] = Retriever(settings, client=db, embedding_model=encoder)
        for split in ("dev", "test"):
            for variant, engine in engines.items():
                print(split, variant, flush=True)
                results.extend(sweep(engine, variant, split, semantic))
            if split == "dev":
                selected = recommend(aggregate(results))
                write_json(output / "choice.json", dict(selection=selected, ranker=ranking_metadata(settings),
                                                        embedding_revision=revision, pools=POOLS, wide=WIDE))
                print("Locked dev choice", selected, flush=True)
    write_jsonl(output / "paired.jsonl", results)
    write_json(output / "summary.json", aggregate(results))
    print("Finished", len(results), "sensitivity measurements", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    run(parser.parse_args().out)

"""Rerun inventory-context ablations for the existing device-topic questions."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import replace
import json
from pathlib import Path
from statistics import mean

import numpy as np

from config.settings import get_settings
from data_pipeline.process import processed_snapshot_paths
from evaluation.lab_dataset import read_jsonl
from evaluation.retrieval_benchmark import read_chunks, write_json, write_jsonl
from evaluation.retrieval_ranking_comparison import (
    ENCODERS, RERANKERS, collapse_source_repetitions, embedding_vectors, locate_model, ordered, rrf,
)
from evaluation.version_benchmark import DEFAULT_CATALOG
from rag.retrieval.bm25 import BM25Index


VARIANTS = {
    "raw_question": "Câu gốc",
    "selected_device": "Gốc + thiết bị",
    "full_snapshot": "Gốc + toàn snapshot",
    "rewrite": "Rewrite",
    "rewrite_with_device": "Rewrite + thiết bị",
}


def compact(device):
    return {key: device.get(key) for key in ("host", "role", "product", "component", "version", "state")}


def summarize(rows):
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["variant"], row["method"]].append(row)
    return [{"variant": variant, "method": method, "questions": len(group),
             "recall_at_5": mean(row["recall_at_5"] for row in group),
             "hit_at_5": mean(row["hit_at_5"] for row in group),
             "max_input_tokens": max(row["query_tokens"] for row in group),
             "truncated_questions": sum(row["query_tokens"] > 512 for row in group)}
            for (variant, method), group in sorted(grouped.items())]


def main():
    from sentence_transformers import CrossEncoder
    from transformers import AutoTokenizer

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--processed", required=True, type=Path)
    parser.add_argument("--model-cache", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    devices = json.loads((args.archive / "inventory.json").read_bytes())["devices"]
    by_host = {entry["host"]: compact(entry) for entry in devices}
    archive = {(row["id"], row["variant"]): row for row in read_jsonl(args.archive / "semantic-results.jsonl") if row["mode"] == "RRF"}
    questions = read_jsonl(args.archive / "semantic-questions.jsonl")
    settings = replace(get_settings(), product_config_file=DEFAULT_CATALOG.resolve(), processed_data_dir=args.processed)
    descriptions = [chunk for chunk in read_chunks(processed_snapshot_paths(settings)["chunks"]) if chunk.section == "overview"]
    documents = collapse_source_repetitions(descriptions)
    by_product = defaultdict(list)
    for doc in documents:
        by_product[doc.product_id].append(doc)
    texts = {}
    eligible = []
    for item in questions:
        question, question_id = item["query"], item["id"]
        docs = by_product[item["product"].casefold()]
        gold = {row["cve"] for row in item["gold"]}
        if not gold <= {doc.cve for doc in docs}:
            continue
        raw = [question]
        selected = [question + "\nObserved service: " + json.dumps(by_host[item["host"]], ensure_ascii=False)]
        full = [question + "\nInventory: " + json.dumps(list(by_host.values()), ensure_ascii=False)]
        rewrites = {}
        for key in ("rewrite", "rewrite_with_device"):
            rewritten = archive[question_id, VARIANTS[key]]["rewrite"]["text"]
            rewrites[key] = raw if rewritten == question else [question, rewritten]
        texts[question_id] = {"raw_question": raw, "selected_device": selected, "full_snapshot": full, **rewrites}
        eligible.append({**item, "gold_cves": gold})

    e5 = ENCODERS["E5-small"]
    model, revision, _, _ = e5
    tokenizer = AutoTokenizer.from_pretrained(locate_model(model, revision, [args.model_cache]), local_files_only=True)
    vectors, document_prefix, query_prefix = embedding_vectors("E5-small", e5, [args.model_cache], {
        "documents": {doc.text for doc in documents},
        "queries": {text for variants in texts.values() for choices in variants.values() for text in choices},
    }, 16, args.out.parent / "embedding-checkpoints")
    lexical = {product: BM25Index([doc.text for doc in docs]) for product, docs in by_product.items()}
    matrix = {product: np.stack([vectors[document_prefix + doc.text] for doc in docs]) for product, docs in by_product.items()}
    model, revision = RERANKERS["mMiniLM"]
    cross_encoder = CrossEncoder(str(locate_model(model, revision, [args.model_cache])), max_length=512,
                                device="cpu", local_files_only=True, trust_remote_code=False)
    rows = []
    for item in eligible:
        query, question_id = item["query"], item["id"]
        product = item["product"].casefold()
        docs = by_product[product]
        bm25 = lexical[product].scores(query)
        sparse = [index for index in ordered(np.asarray(bm25), 30) if bm25[index] > 0]
        pools = {name: rrf(sparse, [ordered(matrix[product] @ vectors[query_prefix + choice], 30) for choice in choices], 30)
                 for name, choices in texts[question_id].items()}
        union = sorted({index for pool in pools.values() for index in pool[:12]})
        values = cross_encoder.predict([(query, docs[index].text) for index in union], batch_size=16, show_progress_bar=False)
        scores = dict(zip(union, values, strict=True))
        for name, order in pools.items():
            tokens = max(len(tokenizer.encode(query_prefix + choice, truncation=False, verbose=False))
                         for choice in texts[question_id][name])
            ranked = sorted(order[:12], key=lambda index: -float(scores[index])) + order[12:]
            for method, hits in (("RRF", order), ("RRF + mMiniLM", ranked)):
                cves = {docs[index].cve for index in hits[:5]}
                matches = cves & item["gold_cves"]
                rows.append({"id": question_id, "variant": name, "method": method, "query_tokens": tokens,
                             "recall_at_5": len(matches) / len(item["gold_cves"]), "hit_at_5": bool(matches),
                             "retrieved_cves": [docs[index].cve for index in hits[:10]]})
    report = {"questions": len(eligible), "excluded_questions": len(questions) - len(eligible),
              "inventory_devices": len(devices), "encoder_input_limit": 512,
              "gold_level": "reviewed advisory CVE IDs", "question_languages": dict(Counter(row["language"] for row in eligible)),
              "rewrite_source": "Replayed prior accepted or fallback Qwen rewrites", "summary": summarize(rows)}
    write_jsonl(args.out / "rankings.jsonl", rows)
    write_json(args.out / "report.json", report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

"""Generate source-backed chunk queries and benchmark ranking without an LLM."""

from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import mean
from tempfile import TemporaryDirectory

from qdrant_client import QdrantClient

from config.settings import DEFAULT_PRODUCT_CONFIG, get_settings
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.process import iter_snapshot_chunks, processed_snapshot_paths
from data_pipeline.product_kb import process_product_snapshot
from rag.retrieval.retriever import Retriever


TOPICS = (
    ("CPU utilization", "mức sử dụng CPU", ("cpu consumption", "cpu usage", "cpu utilization")),
    ("recursion", "xử lý đệ quy", ("recursion", "recursive call", "calls certain functions recursively")),
    ("memory leaks", "rò rỉ bộ nhớ", ("memory leak",)),
    ("certificate verification", "xác minh chứng chỉ", ("certificate verification", "verify certificates", "certificate validation")),
    ("session resumption", "khôi phục phiên", ("session resumption",)),
    ("server logging", "ghi nhật ký máy chủ", ("logging", "log file", "syslog")),
    ("DNSSEC validation", "xác thực DNSSEC", ("dnssec validation", "dnssec validator", "dnssec-validating")),
    ("client disconnection", "ngắt kết nối máy khách", ("client disconnect", "disconnects from")),
    ("compression", "nén dữ liệu", ("compression",)),
    ("IPv6", "IPv6", ("ipv6",)),
)
CUTOFFS = (1, 5, 10)


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_jsonl(path, rows):
    with path.open("w", encoding="utf-8") as file:
        for row in rows:
            file.write(json.dumps(row, ensure_ascii=False) + "\n")


def make_questions(chunks, seed, cases_per_type):
    rng = Random(seed)
    products = defaultdict(list)
    for chunk in chunks:
        products[chunk.product_id].append(chunk)

    questions = []
    for product, product_chunks in sorted(products.items()):
        overviews = defaultdict(list)
        affected = defaultdict(list)
        for chunk in product_chunks:
            if chunk.section == "overview":
                overviews[chunk.vulnerability_id].append(chunk)
            if chunk.section == "applicability" and chunk.version_rule and chunk.version_rule.status == "affected":
                affected[chunk.vulnerability_id].append(chunk)

        def add(kind, key, en, vi, relevant, source_terms=()):
            case_id = f"{product}/{kind}/{key}"
            questions.extend({
                "id": f"{case_id}/{language}", "case_id": case_id, "product_id": product,
                "type": kind, "language": language, "question": question,
                "source_terms": list(source_terms),
                "expected": [{"chunk_id": row.chunk_id, "cve_id": row.vulnerability_id,
                              "section": row.section, "source_url": row.source_url}
                             for row in sorted(relevant, key=lambda row: row.chunk_id)],
            } for language, question in (("en", en), ("vi", vi)))

        candidates = sorted(overviews)
        for cve in rng.sample(candidates, min(cases_per_type, len(candidates))):
            add("cve_lookup", cve, f"What issue does {cve} describe for {product}?",
                f"{cve} mô tả lỗi gì trên {product}?", overviews[cve])

        candidates = sorted(cve for cve, rows in affected.items() if 1 <= len(rows) <= 5)
        for cve in rng.sample(candidates, min(cases_per_type, len(candidates))):
            add("version_evidence", cve, f"Which {product} releases are in the affected ranges for {cve}?",
                f"Các dải phiên bản {product} bị ảnh hưởng bởi {cve} là gì?", affected[cve])

        eligible_topics = []
        for en, vi, terms in TOPICS:
            matches = [chunk for rows in overviews.values() for chunk in rows
                       if any(term in chunk.text.casefold() for term in terms)]
            if 1 <= len(matches) <= max(CUTOFFS):
                eligible_topics.append((en, vi, terms, matches))
        for en, vi, terms, matches in rng.sample(eligible_topics, min(cases_per_type, len(eligible_topics))):
            add("topic_lookup", en.replace(" ", "-"), f"Which {product} advisories concern {en}?",
                f"Cảnh báo bảo mật nào của {product} liên quan đến {vi}?", matches, terms)
    return questions


def summarize(rows):
    scores = {"questions": len(rows)}
    for cutoff in CUTOFFS:
        hits = [set(row["expected_chunk_ids"]) & {hit["chunk_id"] for hit in row["hits"][:cutoff]} for row in rows]
        scores[f"chunk_hit@{cutoff}"] = mean(bool(match) for match in hits)
        scores[f"chunk_recall@{cutoff}"] = mean(len(match) / len(row["expected_chunk_ids"])
                                                 for row, match in zip(rows, hits, strict=True))
        scores[f"cve_hit@{cutoff}"] = mean(bool(set(row["expected_cve_ids"]) & {
            hit["cve_id"] for hit in row["hits"][:cutoff]
        }) for row in rows)
    scores["chunk_mrr@10"] = mean(1 / row["first_relevant_rank"] if row["first_relevant_rank"] else 0 for row in rows)
    return scores


def score_queries(questions, retriever, *, include_default=False):
    methods = {"dense": retriever._dense_search, "bm25": retriever._bm25_search, "rrf": retriever._hybrid_search}
    if include_default:
        methods["default"] = lambda question, k, _product: retriever.search(question, top_k=k).results
    rows = []
    for question in questions:
        expected_chunks = {row["chunk_id"] for row in question["expected"]}
        expected_cves = {row["cve_id"] for row in question["expected"]}
        for mode, search in methods.items():
            hits = search(question["question"], max(CUTOFFS), question["product_id"])
            rows.append({
                **{key: question[key] for key in ("id", "question", "product_id", "type", "language")}, "mode": mode,
                "expected_chunk_ids": sorted(expected_chunks), "expected_cve_ids": sorted(expected_cves),
                "first_relevant_rank": next((rank for rank, hit in enumerate(hits, 1) if hit.point_id in expected_chunks), None),
                "hits": [{"chunk_id": hit.point_id, "cve_id": hit.vulnerability_id, "section": hit.section,
                          "score": hit.score, "source_url": hit.source_url} for hit in hits],
            })
    return rows


def truncation_stats(model_path, chunks, questions, settings):
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
    maximum = json.loads((model_path / "sentence_bert_config.json").read_bytes())["max_seq_length"]

    def measure(texts):
        lengths = [len(ids) for ids in tokenizer(texts, truncation=False, verbose=False)["input_ids"]]
        return {"count": len(lengths), "above_limit": sum(length > maximum for length in lengths),
                "max_tokens": max(lengths)}

    by_section = defaultdict(list)
    for chunk in chunks:
        by_section[chunk.section].append(settings.embedding_document_prefix + chunk.text)
    return {"max_seq_length": maximum, "chunks_by_section": {section: measure(texts) for section, texts in by_section.items()},
            "queries": measure([settings.embedding_query_prefix + row["question"] for row in questions])}


def read_chunks(paths):
    return list(iter_snapshot_chunks(paths))


def run(args, settings):
    manifest = settings.processed_manifest
    published_manifest = manifest.read_bytes()
    paths = processed_snapshot_paths(settings)
    chunks = read_chunks(paths["chunks"])
    chunk_hashes = {path.parent.name: sha256(path.read_bytes()).hexdigest() for path in paths["chunks"]}
    questions = make_questions(chunks, args.seed, args.cases_per_type)
    if not questions:
        raise ValueError("No source-backed questions could be generated from the processed snapshot.")
    questions_file = args.out / "questions.jsonl"
    write_jsonl(questions_file, questions)
    print(f"Saved {len(questions)} queries and their chunk labels before embedding.", flush=True)

    tokens = truncation_stats(args.embedding_path, chunks, questions, settings)
    prepared = prepare_index_input(settings.chunks_data_dir, settings)
    embedded_chunks = {point.payload["chunk_id"]: point.payload["content_hash"] for point in prepared.points}
    if embedded_chunks != {chunk.chunk_id: chunk.content_hash for chunk in chunks} or manifest.read_bytes() != published_manifest:
        raise ValueError("The processed snapshot changed while preparing embeddings. Rerun on a stable snapshot.")
    with closing(QdrantClient(":memory:")) as qdrant:
        indexed = push_index_input(prepared, settings, client=qdrant)
        print(f"Indexed {indexed} chunks in Qdrant.", flush=True)
        rows = score_queries(questions, Retriever(settings, snapshot_paths=paths, client=qdrant))
    write_jsonl(args.out / "results.jsonl", rows)

    modes = {}
    for mode in ("dense", "bm25", "rrf"):
        subset = [row for row in rows if row["mode"] == mode]
        modes[mode] = {"overall": summarize(subset)}
        for field in ("type", "language", "product_id"):
            modes[mode][f"by_{field}"] = {value: summarize([row for row in subset if row[field] == value])
                                          for value in sorted({row[field] for row in subset})}
    write_json(args.out / "report.json", {
        "source": str(args.kb or args.processed), "product_catalog": str(settings.product_config_file),
        "source_manifest_sha256": sha256((args.kb / "manifest.json").read_bytes() if args.kb else published_manifest).hexdigest(),
        "chunk_files_sha256": chunk_hashes,
        "questions_sha256": sha256(questions_file.read_bytes()).hexdigest(),
        "seed": args.seed, "cases_per_type_cap": args.cases_per_type, "chunks_indexed": indexed,
        "questions": len(questions), "cases": len({row["case_id"] for row in questions}),
        "embedding_model": str(args.embedding_path), "document_prefix": settings.embedding_document_prefix,
        "query_prefix": settings.embedding_query_prefix, "vector_size": prepared.vector_size,
        "dense_min_score": settings.min_score, "qdrant": "in-memory", "tokens": tokens, "modes": modes,
        "topic_labels": "Overview chunk text matched at least one frozen topic term; review for semantic completeness.",
    })
    print(f"Report saved to {args.out / 'report.json'}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--kb", type=Path, help="Frozen product crawl to normalize before generating questions")
    sources.add_argument("--processed", type=Path, help="Already published processed data directory from a crawl")
    parser.add_argument("--embedding-path", required=True, type=Path, help="Local Sentence Transformers model snapshot")
    parser.add_argument("--out", required=True, type=Path, help="New output directory")
    parser.add_argument("--catalog", type=Path, help="Product catalog used to prepare the data")
    parser.add_argument("--seed", type=int, default=539)
    parser.add_argument("--cases-per-type", type=int, default=2, help="Maximum cases per product and type")
    args = parser.parse_args()
    if args.cases_per_type < 1:
        parser.error("--cases-per-type must be positive")
    args.embedding_path = args.embedding_path.resolve(strict=True)
    defaults = get_settings()
    catalog = args.catalog or (DEFAULT_PRODUCT_CONFIG.with_name("products.version-gold.json") if args.kb else defaults.product_config_file)
    settings = replace(defaults, product_config_file=catalog, embedding_provider="local", embedding_model=str(args.embedding_path),
                       qdrant_collection="chunk-retrieval-benchmark", min_score=0)
    args.out.mkdir(parents=True, exist_ok=False)
    if args.processed:
        run(args, replace(settings, processed_data_dir=args.processed))
    else:
        with TemporaryDirectory(prefix="processed-", dir=args.out) as directory:
            staged = replace(settings, processed_data_dir=Path(directory))
            process_product_snapshot(args.kb, staged)
            run(args, staged)


if __name__ == "__main__":
    main()

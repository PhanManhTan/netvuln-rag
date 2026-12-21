"""Compare the current production retrieval modes on frozen QA100 cases."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from statistics import mean
from time import perf_counter

from qdrant_client import QdrantClient

from collector.mock_inventory import build_mock_inventory
from config.settings import get_settings
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.product_kb import process_product_snapshot
from evaluation.lab_dataset import read_jsonl
from evaluation.retrieval_benchmark import write_json, write_jsonl
from evaluation.version_benchmark import DEFAULT_CATALOG
from rag.generation.pipeline import RAG
from rag.retrieval.models import SearchBundle
from rag.retrieval.retriever import Retriever


MODES = ("bm25", "rrf", "default", "vector_only", "hybrid_cpe", "hybrid_structured")
POSITIVE_LABELS = {"affected", "asserted"}


class CachedEncoder:
    def __init__(self, model):
        self.model = model
        self.vectors = {}

    def encode(self, text, *, normalize_embeddings):
        key = (text, normalize_embeddings)
        if key not in self.vectors:
            self.vectors[key] = self.model.encode(text, normalize_embeddings=normalize_embeddings)
        return self.vectors[key]


class AuditedRetriever(Retriever):
    def __init__(self, settings, mode, **kwargs):
        super().__init__(settings, **kwargs)
        self.mode = mode
        self.last_bundle = None

    def search_parsed(self, query, top_k=None, *, scope_to_product=False):
        if self.mode in {"bm25", "rrf"} and not query.needs_filter_clarification:
            search = self._bm25_search if self.mode == "bm25" else self._hybrid_search
            hits = search(query.original, top_k or self.settings.top_k, query.product_id)
            bundle = SearchBundle(query, hits, [])
        else:
            bundle = super().search_parsed(query, top_k, scope_to_product=scope_to_product)
        self.last_bundle = bundle
        return bundle


class EvidenceProbe:
    """Keep the production context builder and avoid measuring answer generation."""

    def generate(self, system_prompt, user_prompt, provider=None):
        if system_prompt.startswith("Write one short sentence"):
            return "The cited results summarize the indexed advisories."
        return '{"verdict":"insufficient_evidence","answer":"Retrieval probe.","asserted_cves":[],"affected_cves":[]}'


def expected_labels(gold):
    expected = set(gold.get("must_include", []))
    candidates = set()
    groups = [gold, *gold.get("expected_devices", {}).values()]
    for item in groups:
        expected.update(item.get("expected_version_matches", []))
        for cve, label in item.get("expected_cves", {}).items():
            if label in POSITIVE_LABELS:
                expected.add(cve)
            elif label == "unverified_missing_cpe":
                candidates.add(cve)
    return sorted(expected), sorted(candidates - expected)


def unique(values):
    return list(dict.fromkeys(values))


def summarize(rows):
    positive = [row for row in rows if row["expected_cves"]]
    no_result = [row for row in rows if row["intent"] == "unknown_cve_id"]
    known_device = [row for row in rows if len(row["expected_devices"]) == 1]
    fleet_rows = [row for row in rows if len(row["expected_devices"]) > 1]
    expected_candidates = [row for row in rows if row["expected_unverified_cves"]]

    def recall(group, expected, observed, limit=None):
        return mean(len(set(row[expected]) & set(row[observed][:limit])) / len(row[expected]) for row in group) if group else None

    return {
        "questions": len(rows), "positive_questions": len(positive),
        "cve_recall_at_5": recall(positive, "expected_cves", "ranked_cves", 5),
        "cve_recall_at_10": recall(positive, "expected_cves", "ranked_cves", 10),
        "cve_recall_at_30": recall(positive, "expected_cves", "ranked_cves", 30),
        "prompt_cve_recall": recall(positive, "expected_cves", "prompt_cves"),
        "evidence_delivery_recall": recall(positive, "expected_cves", "delivered_cves"),
        "unverified_candidate_recall": recall(expected_candidates, "expected_unverified_cves", "unverified_cves"),
        "unknown_cve_empty_rate": mean(not row["ranked_cves"] for row in no_result) if no_result else None,
        "single_device_selection_accuracy": mean(row["selected_device"] in row["expected_devices"] for row in known_device) if known_device else None,
        "fleet_device_coverage": mean(len(set(row["expected_devices"]) & set(row["reported_devices"])) / len(row["expected_devices"])
                                      for row in fleet_rows) if fleet_rows else None,
        "pipeline_errors": sum(row["pipeline_error"] is not None for row in rows),
        "mean_pipeline_ms": mean(row["pipeline_ms"] for row in rows),
    }


def benchmark(args):
    from sentence_transformers import SentenceTransformer

    gold = {row["case_id"]: row for row in read_jsonl(args.dataset / "answers.jsonl")}
    questions = read_jsonl(args.dataset / "questions.jsonl")
    fixtures = {name: json.loads((args.fixtures / f"{name}.json").read_bytes()) for name in
                {row["fixture"] for row in questions if row.get("fixture") not in (None, "endpoint_error")}}
    args.out.mkdir(parents=True, exist_ok=False)
    work = args.out / "workspace"
    work.mkdir()
    settings = replace(
        get_settings(), product_config_file=DEFAULT_CATALOG.resolve(), processed_data_dir=work / "processed",
        embedding_provider="local", embedding_model=str(args.embedding.resolve(strict=True)), embedding_device="cpu",
        qdrant_collection="retrieval-comparison", collector_url="", collector_snapshot_file=None, min_score=0,
        top_k=args.top_k, context_max_chars=args.context_chars,
    )
    products = process_product_snapshot(args.kb, settings)
    print(f"Prepared {sum(product['record_count'] for product in products)} records.", flush=True)
    prepared = prepare_index_input(settings.chunks_data_dir, settings)
    encoder = CachedEncoder(SentenceTransformer(settings.embedding_model, device="cpu", local_files_only=True))
    inventory_path = work / "inventory.json"
    rows = []
    with closing(QdrantClient(":memory:")) as index:
        points = push_index_input(prepared, settings, client=index)
        print(f"Indexed {points} chunks once for all modes.", flush=True)
        for mode in MODES:
            config = replace(settings, rag_retrieval_mode=mode if mode not in {"bm25", "rrf"} else "default")
            retriever = AuditedRetriever(config, mode, client=index, embedding_model=encoder)
            direct = RAG(config, retriever=retriever, llm=EvidenceProbe())
            device = RAG(replace(config, collector_snapshot_file=inventory_path), retriever=retriever, llm=EvidenceProbe())
            mode_rows = []
            for question in questions:
                fixture = question.get("fixture")
                rag = device if fixture else direct
                if fixture:
                    payload = "null" if fixture == "endpoint_error" else build_mock_inventory(fixtures[fixture]).model_dump_json()
                    inventory_path.write_text(payload, encoding="utf-8")
                retriever.last_bundle = None
                start = perf_counter()
                error = None
                try:
                    result = rag.ask(**question["request"])
                except Exception as exc:
                    result = {}
                    error = f"{type(exc).__name__}: {exc}"
                elapsed_ms = (perf_counter() - start) * 1000
                case = gold[question["case_id"]]
                required, unverified = expected_labels(case)
                bundle = retriever.last_bundle
                prompt = result.get("prompt_cves", [])
                # Structured lists let the backend deliver citations independently of the LLM's summary budget.
                citations = [entry["vulnerability_id"] for entry in result.get("citations", [])] if result.get("answer_format") == "structured_cpe" else []
                selected = result.get("device", {}).get("device_id")
                mode_rows.append({
                    "mode": mode, "question_id": question["id"], "case_id": question["case_id"],
                    "question": question["request"]["question"], "intent": case["intent"],
                    "language": question["language"], "evidence_scope": case["evidence_scope"], "fixture": fixture,
                    "expected_cves": required, "expected_unverified_cves": unverified,
                    "ranked_cves": unique(hit.vulnerability_id for hit in bundle.results) if bundle else [],
                    "unverified_cves": unique(hit.vulnerability_id for hit in bundle.unverified_candidates) if bundle else [],
                    "prompt_cves": prompt, "delivered_cves": unique(prompt + citations),
                    "expected_devices": sorted(case.get("expected_devices", {})), "selected_device": selected,
                    "reported_devices": sorted(result.get("device_results") or ([selected] if selected else [])),
                    "inventory_status": result.get("inventory_status"), "pipeline_error": error, "pipeline_ms": elapsed_ms,
                })
            rows.extend(mode_rows)
            write_jsonl(args.out / f"{mode}.jsonl", mode_rows)
            print(f"{mode}: {len(mode_rows)} questions, {sum(row['pipeline_error'] is not None for row in mode_rows)} errors.", flush=True)
    summary = []
    for mode in MODES:
        mode_rows = [row for row in rows if row["mode"] == mode]
        groups = {"all": mode_rows, **{
            key: [row for row in mode_rows if row["evidence_scope"] == key] for key in sorted({row["evidence_scope"] for row in mode_rows})
        }}
        for name, group in groups.items():
            summary.append({"mode": mode, "cohort": name, **summarize(group)})
    with (args.out / "summary.csv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(summary[0]))
        writer.writeheader()
        writer.writerows(summary)
    write_json(args.out / "report.json", {
        "questions": len(questions), "cases": len(gold), "index_points": points,
        "embedding_model": settings.embedding_model, "top_k": args.top_k, "context_chars": args.context_chars,
        "modes": list(MODES), "generation": "local no-op evidence probe", "cached_query_vectors": len(encoder.vectors),
        "provenance": {str(path): sha256(path.read_bytes()).hexdigest() for path in (
            args.kb / "manifest.json", args.dataset / "questions.jsonl", args.dataset / "answers.jsonl",
            *(args.fixtures / f"{name}.json" for name in sorted(fixtures)))},
        "errors": dict(Counter(row["pipeline_error"] for row in rows if row["pipeline_error"])),
        "summary": summary,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("data/curated/qa100-v3"))
    parser.add_argument("--fixtures", type=Path, default=Path("data/curated/qa100-v2/fixtures"))
    parser.add_argument("--kb", type=Path, default=Path("data/reference/nvd/product-kb/2026-12-11"))
    parser.add_argument("--embedding", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--top-k", type=int, default=30)
    parser.add_argument("--context-chars", type=int, default=6000)
    benchmark(parser.parse_args())


if __name__ == "__main__":
    main()

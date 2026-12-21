"""Paired retrieval validation on fixed advisory text and release membership labels."""

from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory

from huggingface_hub import snapshot_download
from qdrant_client import QdrantClient

from config.settings import DEFAULT_PRODUCT_CONFIG, ChunkOptions, Settings
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.product_kb import process_product_snapshot
from data_pipeline.versioning import MatchStatus
from evaluation.lab_dataset import read_jsonl
from evaluation.qa_rubric import VERSION_SOURCE_REVIEW, apply_version_source_review, read_answers
from evaluation.retrieval_benchmark import write_json, write_jsonl
from evaluation.retrieval_ranking_comparison import ENCODERS
from rag.retrieval.retriever import Retriever, _in_query_scope, _rerank_verified, ranking_metadata


KB = Path("data/reference/nvd/product-kb/2026-12-11")
SEMANTIC = Path("data/benchmarks/retrieval-en/semantic_cases.jsonl")
GOLD = Path("data/reference/nvd/version-gold")
RELEASES = {"dev": GOLD / "2026-12-11", "test": GOLD / "2026-12-11-expanded"}
CUTOFFS = (1, 3, 5, 10, 20, 30, 50)
LIMITS = (None, 64, 96, 128)
METHODS = ("BM25", "Dense", "Hybrid")
SELECTION = (
    "Among representations with no MiniLM truncation, maximize dev anchor recall at 5, "
    "then MRR at 5, then prefer fewer chunks. Compare all three first-stage methods. "
    "For the structured RRF path, take the smallest K retaining at least 95% of the best "
    "dev hybrid anchor recall and 95% of the best dev hybrid pre-matcher CVE recall. "
    "If no K satisfies both, maximize the smaller fraction, preferring lower K."
)


def semantic_questions():
    questions = read_jsonl(SEMANTIC)
    topics = {s: {q["case"] for q in questions if q["split"] == s} for s in RELEASES}
    if topics["dev"] & topics["test"] or not all(topics.values()):
        raise ValueError("Semantic splits must contain disjoint topics")
    return questions


def version_questions(split):
    if split == "all":
        return [item for source in RELEASES for item in version_questions(source)]
    folder = RELEASES[split]
    answers = apply_version_source_review(read_answers(folder / "answers.csv"),
                                          json.loads(VERSION_SOURCE_REVIEW.read_bytes()))
    gold = {a["case_id"]: a for a in answers}
    return [(q, gold[q["case_id"]]) for q in read_jsonl(folder / "questions.jsonl")]


def evidence_score(hits, anchors):
    """A CVE mention is insufficient. Its returned chunk must contain the reviewed phrase."""
    found, first = set(), 0
    for position, hit in enumerate(hits, 1):
        text = " ".join(hit.text.casefold().split())
        for key, (cve, phrase) in anchors.items():
            if hit.vulnerability_id == cve and " ".join(phrase.casefold().split()) in text:
                found.add(key)
                first = first or position
    return dict(recall=len(found) / len(anchors), mrr=1 / first if first else 0,
                hits=len(found), required=len(anchors))


def membership_score(hits, gold):
    refs = json.loads(gold["gold_refs"])
    expected = set(gold["must_include"])
    predicted = {hit.vulnerability_id: hit.source_url for hit in hits}
    correct = expected.intersection(predicted)
    linked = sum(predicted[cve] in refs.get(cve, []) for cve in correct)
    return dict(recall=len(correct) / len(expected), precision=len(correct) / len(predicted) if predicted else 0,
                f1=2 * len(correct) / (len(expected) + len(predicted)), exact=int(expected == predicted.keys()),
                hits=len(correct), returned=len(predicted), required=len(expected), linked=linked,
                misses=sorted(expected - predicted.keys()), extras=sorted(predicted.keys() - expected))


class PairedRetriever(Retriever):
    """Reuse identical Qdrant and BM25 prefixes across cutoffs. Production RRF still runs per K."""

    def rankings(self, text, product, allowed=None):
        depth = max(CUTOFFS) * 3
        self.lexical = super()._bm25_search(text, depth, product, allowed_cves=allowed)
        self.dense = super()._dense_search(text, depth, product, allowed_cves=allowed, per_cve=allowed is not None)
        for k in CUTOFFS:
            hybrid = self._hybrid_search(text, k, product, allowed_cves=allowed)
            yield k, {"BM25": self.lexical[:k], "Dense": self.dense[:k], "Hybrid": hybrid}

    def _bm25_search(self, question, top_k, product_id, **filters):
        return self.lexical[:top_k]

    def _dense_search(self, question, top_k, product_id, **filters):
        return self.dense[:top_k]


def evaluate(engine, questions, releases, variant, split, *, rerank=False):
    rows = []
    for q in questions:
        if split != "all" and q["split"] != split:
            continue
        base = dict(variant=variant, split=split, task="semantic", id=q["id"], case=q["case"])
        for k, orders in engine.rankings(q["query"], q["product_id"]):
            if rerank and k == 20:
                reranked = _rerank_verified(q["query"], orders["Hybrid"], engine.settings)
                for cutoff in (1, 5, 10):
                    rows.append(dict(**base, method="Hybrid + CE", k=cutoff,
                                     **evidence_score(reranked[:cutoff], q["gold"])))
            for method, hits in orders.items():
                rows.append(dict(**base, method=method, k=k, **evidence_score(hits, q["gold"])))

    for q, gold in releases:
        query = engine.parse(q["request"]["question"], use_default_product=False)
        if (query.product_id, query.version) != (gold["product"].lower(), gold["version"]) or query.unresolved_filters:
            raise ValueError(f"Unexpected parsed release or filter for {q['id']}")
        # All arms share the same product, year and severity filters. No labels enter retrieval.
        allowed = {cid for (pid, cid), record in engine.records.items()
                   if pid == query.product_id and _in_query_scope(record, query)}
        decisions = [d for d in engine._structured_decisions(query) if d.status == MatchStatus.AFFECTED]
        verified = engine._confirmed_inventory(query, decisions)
        by_id = {hit.vulnerability_id: hit for hit in verified}
        base = dict(variant=variant, split=split, task="version", id=q["id"], case=q["case_id"])
        for k, orders in engine.rankings(query.original, query.product_id, allowed):
            for method, hits in orders.items():
                rows.append(dict(**base, method=method, k=k, **membership_score(hits, gold)))
            shortlist = [by_id[h.vulnerability_id] for h in orders["Hybrid"] if h.vulnerability_id in by_id]
            rows.append(dict(**base, method="Hybrid + filter", k=k, **membership_score(shortlist, gold)))
            # Structured mode keeps every verified ID. RRF and CE only change their order.
            rows.append(dict(**base, method="Hybrid + full matcher", k=k, **membership_score(verified, gold)))
    return rows


def check_production(engine, releases, variant, split, k, results):
    """Run the real structured retriever and verify membership and links for each question."""
    expected = {r["id"]: r for r in results
                if r["split"] == split and r["variant"] == variant and r["k"] == k
                and r["method"] == "Hybrid + full matcher"}
    for q, gold in releases:
        bundle = engine.search(q["request"]["question"], top_k=k)
        measured = membership_score(bundle.results, gold)
        reference = expected[q["id"]]
        if any(reference[key] != value for key, value in measured.items()):
            raise ValueError(f"Runtime changed verified evidence for {q['id']}")
        results.append(dict(variant=variant, split=split, task="version", id=q["id"], case=q["case_id"],
                            method="Production + CE", k=k, **measured))


def aggregate(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(row[key] for key in ("variant", "split", "task", "method", "k"))].append(row)
    summary = []
    for (variant, split, task, method, k), group in sorted(groups.items()):
        metrics = ("recall", "mrr") if task == "semantic" else ("recall", "precision", "f1", "exact")
        values = {metric: mean(r[metric] for r in group) for metric in metrics}
        totals = {key: sum(r[key] for r in group) for key in ("hits", "required", "linked", "returned")
                  if key in group[0]}
        summary.append(dict(variant=variant, split=split, task=task, method=method, k=k,
                            questions=len(group), cases=len({r["case"] for r in group}), **values, **totals))
    return summary


def select(summary, profiles):
    eligible = {p["variant"]: p["chunks"] for p in profiles if p["truncated"] == 0}
    dev = [r for r in summary if r["split"] == "dev" and r["variant"] in eligible]
    winner = max((r for r in dev if r["task"] == "semantic" and r["k"] == 5 and r["method"] in METHODS),
                 key=lambda r: (r["recall"], r["mrr"], -eligible[r["variant"]]))
    recalls = {(r["task"], r["k"]): r["recall"] for r in dev
               if r["variant"] == winner["variant"] and r["method"] == "Hybrid"}
    tasks = ("semantic", "version")
    peaks = {task: max(recalls[task, k] for k in CUTOFFS) for task in tasks}
    if not all(peaks.values()):
        raise ValueError("No usable hybrid retrieval signal")
    retained = {k: min(recalls[t, k] / peaks[t] for t in tasks) for k in CUTOFFS}
    cutoff = next((k for k in CUTOFFS if retained[k] >= .95), max(CUTOFFS, key=retained.get))
    return dict(variant=winner["variant"], semantic_method=winner["method"], hybrid_k=cutoff,
                retained_fraction=retained[cutoff], rule=SELECTION)


def run(args):
    from sentence_transformers import SentenceTransformer

    name, revision, _, _ = ENCODERS["MiniLM"]
    path = args.embedding_path or Path(snapshot_download(
        name, revision=revision, ignore_patterns=["onnx/*", "openvino/*", "*.h5", "*.ot", "tf_model.*"]))
    if path.name != revision:
        raise ValueError(f"Use the MiniLM snapshot directory ending in {revision}")
    encoder = SentenceTransformer(str(path), device=args.device)
    cohort = "all" if args.compare_all else "dev"
    questions = read_jsonl(SEMANTIC) if args.compare_all else semantic_questions()
    releases = version_questions(cohort)
    for items in (questions, [q for q, _ in releases]):
        if not items or len({q["id"] for q in items}) != len(items):
            raise ValueError("Each comparison needs distinct question IDs")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    settings = Settings(product_config_file=DEFAULT_PRODUCT_CONFIG, embedding_model=str(path),
                        embedding_provider="local", embedding_device=args.device,
                        embedding_document_prefix="", embedding_query_prefix="", min_score=0,
                        qdrant_collection="validation", collector_url="", collector_snapshot_file=None,
                        rag_retrieval_mode="hybrid_structured", rag_reranker="cross_encoder", top_k=20)
    inputs = [KB / "manifest.json", SEMANTIC, DEFAULT_PRODUCT_CONFIG, VERSION_SOURCE_REVIEW,
              *(folder / name for folder in RELEASES.values() for name in ("answers.csv", "questions.jsonl"))]
    write_json(out / "protocol.json", dict(selection=None if args.compare_all else SELECTION,
                                          cohort=cohort, cutoffs=CUTOFFS, model=name, revision=revision,
                                          device=str(encoder.device), ranker=ranking_metadata(settings),
                                          inputs={f"{p.parent.name}/{p.name}": sha256(p.read_bytes()).hexdigest()
                                                  for p in inputs}))
    profiles, results = [], []
    with TemporaryDirectory() as directory:
        work = Path(directory)
        for tokens in LIMITS:
            for view in ("overview", "all"):
                variant = f"{view}-{tokens or 'whole'}"
                local = replace(settings, processed_data_dir=work / variant,
                                chunking=ChunkOptions(sections=("overview",) if view == "overview" else None,
                                                      max_tokens=tokens))
                print("Building", variant, flush=True)
                products = process_product_snapshot(KB, local)
                index = prepare_index_input(local.chunks_data_dir, local)
                with closing(QdrantClient(":memory:")) as db:
                    count = push_index_input(index, local, client=db, require_new_collection=True)
                    engine = PairedRetriever(local, client=db, embedding_model=encoder)
                    lengths = [len(encoder.tokenizer.encode(c.text, truncation=False, verbose=False))
                               for c in engine.chunks]
                    if count != len(lengths) or count != db.count(local.qdrant_collection, exact=True).count:
                        raise ValueError("Qdrant count mismatch")
                    profile = dict(variant=variant, view=view, limit=tokens,
                                   records=sum(p["record_count"] for p in products), chunks=count,
                                   tokens=sum(lengths), max_length=max(lengths),
                                   truncated=sum(n > encoder.max_seq_length for n in lengths))
                    if tokens and profile["max_length"] > tokens:
                        raise ValueError("Chunk token budget exceeded")
                    print(profile, flush=True)
                    profiles.append(profile)
                    results.extend(evaluate(engine, questions, releases, variant, cohort))
                    if args.compare_all and variant == "all-128":
                        production = Retriever(local, client=db, embedding_model=encoder)
                        check_production(production, releases, variant, cohort, settings.top_k, results)
                    write_json(out / "profiles.json", profiles)
                    if not args.compare_all:
                        write_json(out / "dev.json", aggregate(results))
                del index, engine

        if not args.compare_all:
            validate_selection(settings, encoder, work, out, profiles, questions, results)
    write_jsonl(out / "questions.jsonl", results)
    write_json(out / "summary.json", aggregate(results))
    print("Finished", len(results), "paired measurements", flush=True)


def validate_selection(settings, encoder, work, out, profiles, questions, results):
    """Optional configuration selection with a separate cohort for the final check."""
    choice = select(aggregate(results), profiles)
    write_json(out / "selection.json", choice)
    print("Locked selection", choice, flush=True)
    # Open the second release cohort only after locking the selection.
    for variant in dict.fromkeys((choice["variant"], "all-128")):
        selected = replace(settings, processed_data_dir=work / variant)
        index = prepare_index_input(selected.chunks_data_dir, selected)
        with closing(QdrantClient(":memory:")) as db:
            push_index_input(index, selected, client=db, require_new_collection=True)
            engine = PairedRetriever(selected, client=db, embedding_model=encoder)
            releases = version_questions("test")
            results.extend(evaluate(engine, questions, releases, variant, "test", rerank=True))
            # Re-run the actual structured retriever with CE to check the set-level invariant.
            production = Retriever(selected, client=db, embedding_model=encoder)
            k = choice["hybrid_k"] if variant == choice["variant"] else settings.top_k
            check_production(production, releases, variant, "test", k, results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--compare-all", action="store_true",
                        help="Score every configuration on the same questions without selecting a winner")
    parser.add_argument("--embedding-path", type=Path, help="Optional local pinned MiniLM snapshot")
    parser.add_argument("--device", choices=("cpu", "cuda"), default=None)
    run(parser.parse_args())

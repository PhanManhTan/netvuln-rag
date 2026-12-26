"""Check the overview chunk change end to end: crawl, process, freeze questions, embed and retrieve.

1. Crawl NVD live for every product and process it. Compare the CVE sets with the archived catalog.
2. Freeze the bilingual questions and labels from the pinned dataset (topics, lookup, application).
3. Rank topic questions with E5-base at 256 tokens: current versus baseline chunker,
   overview chunks only (as evaluated) versus every section (as served).
4. Replay the 282 application questions with the current chunker through the full matcher.

The live crawl only checks that the pipeline still runs. Labels are frozen, so scores use the archive.
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from shutil import copytree
from time import perf_counter

import pandas as pd

from config.products import get_product_catalog
from data_pipeline.crawl import crawl_product
from data_pipeline.process import process_data, processed_snapshot_paths
from data_pipeline.schemas import VulnerabilityRecord
import evaluation.embedding_chunks as splitting
from evaluation.bilingual import prepare, save
from evaluation.bilingual_search import METRICS, evaluate
from evaluation.embedding_application import configure, measure
from evaluation.embedding_chunks import native_tokenizer, split_records, token_counter
from evaluation.retrieval_ranking_comparison import ENCODERS

ENCODER, BUDGET, DEPTH = "E5-base", 256, 20
METHODS = ("BM25", "Dense", "Hybrid", "Hybrid + rerank")
NOTE_MARKERS = ("Exact-CPE applicability", "outside the profile's modeled conditions")


def load_chunker(path):
    spec = importlib.util.spec_from_file_location("baseline_chunker", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.create_chunks


def read_records(settings):
    rows = {}
    for path in processed_snapshot_paths(settings)["structured"]:
        for line in path.read_text(encoding="utf8").splitlines():
            if line.strip():
                record = VulnerabilityRecord.model_validate_json(line)
                rows[record.product_id, record.vulnerability_id] = record
    return rows


def live_crawl(work, output, corpus, device):
    """Report drift against the archive. A failed product is recorded, not fatal."""
    settings = configure(work / "live-raw", work / "live", ENCODER, device)
    report = []
    for profile in get_product_catalog(settings.product_config_file).products:
        start = perf_counter()
        try:
            crawl_product(profile, settings=settings)
            error = None
        except Exception as exc:  # noqa: BLE001 - keep the other products running
            error = f"{type(exc).__name__}: {exc}"
        report.append(dict(product=profile.product_id, seconds=round(perf_counter() - start, 1), error=error))
        print("Crawl", report[-1], flush=True)
    crawled = [r["product"] for r in report if r["error"] is None]
    if crawled:
        for result in process_data(crawled, settings=settings):
            print("Processed", {k: result.get(k) for k in ("product_id", "record_count", "chunk_count")},
                  flush=True)
        live = read_records(settings)
        for row in report:
            if row["error"]:
                continue
            p = row["product"]
            now = {cve for product, cve in live if product == p}
            before = {cve for product, cve in corpus if product == p}
            row.update(records=len(now), archived=len(before), new=sorted(now - before),
                       missing=sorted(before - now))
    save(output / "crawl.jsonl", report)
    return report


def ranking(corpus, cases, device, baseline):
    """Score both chunkers on the same questions. Only the chunk text differs."""
    length = token_counter(native_tokenizer(ENCODER), ENCODERS[ENCODER][2])
    locks = {(BUDGET, "none" if method == "BM25" else ENCODER, method, DEPTH) for method in METHODS}
    current = splitting.create_chunks
    rows, stats = [], []
    for chunker, create in (("current", current), ("baseline", baseline)):
        splitting.create_chunks = create
        try:
            chunks = list(split_records(corpus, BUDGET, length))
        finally:
            splitting.create_chunks = current
        overview = [c for c in chunks if c.section == "overview"]
        parts = Counter(Counter(c.record_id for c in overview).values())
        stats.append(dict(chunker=chunker, chunks=len(chunks), overview=len(overview), single_part=parts[1],
                          with_cpe_notes=sum(any(m in c.text for m in NOTE_MARKERS) for c in overview)))
        print("Chunks", stats[-1], flush=True)
        for scope, docs in (("overview", overview), ("all sections", chunks)):
            for row in evaluate(cases, docs, BUDGET, device, locks):
                rows.append({**row, "chunker": chunker, "scope": scope, "chunks": len(docs)})
    return pd.DataFrame(rows), pd.DataFrame(stats)


def summarize(frame):
    keys = ["chunker", "scope", "split", "method"]
    by_lang = frame.groupby(keys + ["lang"])[METRICS].mean()
    table = by_lang.groupby(keys).mean().reset_index()
    counts = frame.groupby(keys).agg(questions=("id", "size"), first_correct=("hit1", "sum")).reset_index()
    return table.merge(counts, on=keys), by_lang.reset_index()


def paired(frame):
    """Per question, Hybrid + rerank: current versus baseline chunker in the same scope."""
    picked = frame[frame.method == "Hybrid + rerank"]
    wide = picked.pivot_table(index=["scope", "split", "id"], columns="chunker", values="hit1").reset_index()
    wide["better"] = (wide.current > wide.baseline).astype(int)
    wide["worse"] = (wide.current < wide.baseline).astype(int)
    return wide.groupby(["scope", "split"])[["better", "worse"]].sum().reset_index()


def run(output, device, baseline_path, skip_crawl):
    output.mkdir(parents=True, exist_ok=True)
    root, corpus, app_cases, _ = prepare(output / "questions")
    topics = [json.loads(line) for split in ("dev", "test")
              for line in (output / "questions" / f"topics-{split}.jsonl").read_text(encoding="utf8").splitlines()]
    print("Frozen", len(topics), "topic questions and", len(app_cases), "application questions", flush=True)
    with TemporaryDirectory() as folder:
        work = Path(folder)
        if not skip_crawl:
            live_crawl(work, output, corpus, device)

        frame, stats = ranking(corpus, topics, device, load_chunker(baseline_path))
        save(output / "ranks.jsonl", frame.to_dict("records"))
        stats.to_json(output / "chunks.json", orient="records", indent=2)
        table, by_lang = summarize(frame)
        table.to_json(output / "ranking.json", orient="records", indent=2)
        by_lang.to_json(output / "ranking-language.json", orient="records", indent=2)
        changes = paired(frame)
        changes.to_json(output / "paired.json", orient="records", indent=2)
        print("Ranking", table.round(4).to_string(index=False), flush=True)
        print("Paired Hybrid + rerank", changes.to_string(index=False), flush=True)

        raw = work / "raw"
        copytree(root / "catalog-v1/raw", raw)
        rows, profile = measure(raw, work / "application", output, corpus, app_cases, ENCODER, device, None)
    save(output / "answers.jsonl", rows)
    answers = pd.DataFrame(rows)
    overall = answers.groupby(["split"]).agg(
        n=("exact", "size"), exact=("exact", "sum"), required=("required", "sum"),
        recovered=("recovered", "sum"), links=("links", "sum"), correct=("correct", "sum"),
        pending=("pending", "sum"), shortlisted=("shortlisted", "sum"), median_ms=("ms", "median")).reset_index()
    overall["precision"] = overall.correct / overall.links
    overall["coverage"] = overall.correct / overall.required
    overall["shortlist_recall"] = overall.shortlisted / overall.required
    overall.to_json(output / "application.json", orient="records", indent=2)
    (output / "profile.json").write_text(json.dumps(profile, indent=2), encoding="utf8")
    print("Application", profile, flush=True)
    print("Application", overall.round(4).to_string(index=False), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--device", default="cuda:0")
    parser.add_argument("--baseline-chunker", type=Path, required=True,
                        help="Previous chunker.py, for a paired comparison on the same questions")
    parser.add_argument("--skip-crawl", action="store_true")
    args = parser.parse_args()
    run(args.output, args.device, args.baseline_chunker, args.skip_crawl)

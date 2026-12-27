"""Audit the complete six-product corpus, all bilingual questions and separate edge cases."""
import argparse
from contextlib import closing
from datetime import timedelta
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import pandas as pd
from qdrant_client import QdrantClient

from config.settings import ChunkOptions
from data.nt539.end_to_end.retrieve import clock, inventory
from data_pipeline.chunker import create_chunks
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.process import process_data, processed_snapshot_paths
from evaluation.bilingual import DETAIL, NAMES, paired, prepare, save, topics
from evaluation.bilingual_search import METRICS, evaluate
from evaluation.embedding_application import ObservedRetriever, configure, replay
from rag.generation.pipeline import RAG

MODEL, BUDGET, K = "E5-base", 256, 20


def extra_cases(cases):
    """Vary one property at a time. These templates never enter the primary benchmark."""
    releases = [q for q in cases if q["kind"] == "list" and q["lang"] == "en"]
    for i, q in enumerate(releases):
        p, v = q["product"], q["release"]
        name, host = NAMES[p], f"LAB{i:03d}"
        other = next(r for r in releases if r["product"] != p)
        sibling = next(r for r in releases if r["product"] == p and r["release"] != v)
        device = dict(device_id=host, product_id=p, component=p, running=True, version=v)
        req = f"{name} {v}"
        choices = [
            ("slash", f"Which CVEs affect {name}/{v}?", f"{name}/{v} có lỗ hổng nào?"),
            ("underscore", f"List CVEs for {name}_{v}.", f"Liệt kê CVE của {name}_{v}."),
            ("short_version", f"Which CVEs affect {name} v{v}?", f"{name} bản {v} có lỗ hổng gì?"),
            ("two_versions", f"Which CVEs affect {req} and {sibling['release']}?",
             f"CVE nào ảnh hưởng tới {req} và {name} {sibling['release']}?"),
            ("two_products", f"Which CVEs affect {req} and {NAMES[other['product']]} {other['release']}?",
             f"Liệt kê CVE của {req} và {NAMES[other['product']]} {other['release']}."),
            ("relative_date", f"Which CVEs affected {req} last month?",
             f"Tháng trước {req} có lỗ hổng nào?"),
            ("unsupported_task", f"Explain how to install {req}.", f"Hướng dẫn cài đặt {req}."),
            ("stale", f"Which vulnerabilities affect {host}?", f"Thiết bị {host} có lỗ hổng nào?"),
            ("stopped", f"List known CVEs for {host}.", f"Máy {host} có những CVE nào?"),
            ("observed_version", f"Which CVEs affect {host}? My note says {name} {sibling['release']}.",
             f"Máy {host} có lỗ hổng nào? Ghi chú cũ ghi {name} {sibling['release']}."),
        ]
        for kind, en, vi in choices:
            status = "answered"
            obs = None
            if kind in ("two_versions", "two_products", "relative_date"):
                status = "clarification_needed"
            if kind == "unsupported_task":
                status = "out_of_scope"
            if kind in ("stale", "stopped", "observed_version"):
                obs = {**device, "running": kind != "stopped"}
                if kind != "observed_version":
                    status = "insufficient_evidence"
            yield from paired(f"extra/{p}/{v}/{kind}", p, "extra", en, vi, kind=kind, status=status,
                              release=v, inventory=obs)


def check_routes(engine, cases):
    """Score routing and target resolution separately from completeness of the CVE set."""
    for q in cases:
        when = clock + timedelta(seconds=600) if q["kind"] == "stale" else clock
        app = RAG(engine.settings, retriever=engine, summarize_structured=False,
                  frozen_inventory=inventory(q["inventory"]), inventory_reference_time=when)
        result = app.ask(q["question"])
        parsed = result.get("parsed_query", {})
        if q["status"] == "answered":
            correct = (result["status"] == "answered" and parsed.get("product_id") == q["product"]
                       and parsed.get("version") == q["release"])
        else:
            correct = (result["status"] == q["status"] and not result.get("citations")
                       and not result.get("affected_cves"))
        yield dict(id=q["id"], lang=q["lang"], product=q["product"], kind=q["kind"], correct=correct,
                   question=q["question"], expected=q["status"], actual=result["status"],
                   target=parsed.get("product_id"), resolved=parsed.get("version"))


def check_ids(engine, lookups):
    for q in lookups:
        matches = engine.search(q["question"]).results
        cid, = q["expected"]
        good = bool(matches and matches[0].vulnerability_id == cid and matches[0].source_url == DETAIL + cid
                    and matches[0].payload["product_id"] == q["product"])
        yield dict(id=q["id"], product=q["product"], lang=q["lang"], split=q["split"], correct=good,
                   question=q["question"], expected=cid, found=matches[0].vulnerability_id if matches else None,
                   source=matches[0].source_url if matches else None)


class RetrievalProbe(ObservedRetriever):
    """Observe the real search and matcher without handing them the reference IDs."""
    def _inventory_priorities(self, query, limit):
        top = super()._inventory_priorities(query, limit)
        self.pools = {limit: list(top)}
        # Run each K separately because RRF candidate depth also changes with K.
        for k in (1, 5, 10, 50):
            self.pools[k] = list(super()._inventory_priorities(query, k))
        # Each extra call replaces the recorded shortlist. Restore the production depth.
        self.shortlist = top
        return top

    def _confirmed_inventory(self, query, decisions):
        hits = super()._confirmed_inventory(query, decisions)
        self.verified = [hit.vulnerability_id for hit in hits]
        return hits


def trace_retrieval(engine, queries):
    for q in queries:
        engine.pools, engine.verified = {}, []
        result, = replay(engine, [q], MODEL)
        cited = [c["vulnerability_id"] for c in result["citations"]]
        if sorted(engine.verified) != sorted(cited):
            raise ValueError(f"Reranking or rendering changed the verified set for {q['id']}")
        # A release can be searched and still match only conditional records. Those need review, so the
        # application reports insufficient evidence after a real search.
        searched = result["status"] == "answered" or bool(result["review"])
        if searched != bool(engine.pools):
            raise ValueError(f"Missing or unexpected retrieval trace for {q['id']}")
        yield dict(**result, shortlists=engine.pools, verified=engine.verified)


def retrieval_rows(queries, results):
    """Score raw candidates, in-pool filtering and complete matching on positive questions."""
    for q, result in zip(queries, results, strict=True):
        if q["status"] != "answered":
            continue
        expected = set(q["expected"])
        verified = set(result["verified"])
        for depth, short in sorted(result["shortlists"].items()):
            pool = set(short)
            groups = [("Hybrid", pool), ("Filter shortlist", pool & verified)]
            if depth == K:
                groups.append(("Full matcher", verified))
            for stage, ids in groups:
                yield dict(id=q["id"], split=q["split"], k=depth, stage=stage,
                           required=len(expected), returned=len(ids), hits=len(ids & expected),
                           misses=sorted(expected - ids), extras=sorted(ids - expected),
                           exact=int(expected == ids))


def ranking_inputs(raw, engine):
    """Use one raw CVE per product and ID. Never let repeated query pages boost a document."""
    original = {}
    for file in sorted(raw.rglob("page_*.json")):
        product = file.relative_to(raw).parts[0]
        for item in json.loads(file.read_bytes())["vulnerabilities"]:
            cve = item["cve"]
            original.setdefault((product, cve["id"]), json.dumps(cve, ensure_ascii=False))
    if original.keys() != engine.records.keys():
        raise ValueError("Source coverage changed between representations")
    for layout in ("raw", "description", "overview", "chunks"):
        docs = []
        for key, record in sorted(engine.records.items()):
            if layout == "chunks":
                docs.extend(c for c in engine._chunks_by_record[key] if c.section == "overview")
                continue
            if layout == "raw":
                text = original[key]
            elif layout == "description":
                text = record.description
            else:
                text = next(c.text for c in create_chunks(record, options=ChunkOptions())
                            if c.section == "overview")
            docs.append(SimpleNamespace(text=text, product_id=key[0], vulnerability_id=key[1]))
        if {(d.product_id, d.vulnerability_id) for d in docs} != set(engine.records):
            raise ValueError("An advisory is missing from the ranking input")
        yield layout, docs


def batches(queries, size, run, folder, suite, methods=()):
    """Check one batch at a time and persist it before advancing."""
    if size < 1:
        raise ValueError("Batch size must be positive")
    folder.mkdir(exist_ok=True, parents=True)
    for offset in range(0, len(queries), size):
        part = queries[offset:offset + size]
        result = list(run(part))
        pairs = {(item["id"], item.get("method")) for item in result}
        expected = {(q["id"], method) for q in part for method in (methods or [None])}
        if len(result) != len(expected) or pairs != expected:
            raise ValueError(f"Missing or duplicate {suite} results at offset {offset}")
        save(folder / f"{suite}-{offset:04d}.jsonl", result)
        print("Verified batch", suite, offset + len(part), "/", len(queries), flush=True)
        yield from result


def rank_all(raw, engine, questions, device, folder, size):
    methods = ["BM25", "Dense", "Hybrid"]
    methods += [m + " + rerank" for m in methods]
    locks = {(BUDGET, "none" if m.startswith("BM25") else MODEL, m, K) for m in methods}
    for layout, docs in ranking_inputs(raw, engine):
        if layout == "chunks":
            save(folder.parent / "passages.jsonl",
                 (dict(chunk=c.chunk_id, product=c.product_id, cve=c.vulnerability_id,
                       text=c.text, source=c.source_url) for c in docs))
        # Split questions only. Every batch searches the same full corpus.
        def rank(part):
            return evaluate(part, docs, BUDGET, device, locks, include_top5=True)

        for r in batches(questions, size, rank, folder, layout, methods):
            yield {**r, "layout": layout, "documents": len(docs)}


def write_report(folder, name, frame):
    frame.to_json(folder / f"{name}.json", orient="records", indent=2)
    print(name, frame.round(4).to_string(index=False), flush=True)


def compare_runs(before, after, suite):
    """Pair the old and new items. Ignore timing and compare the original questions exactly."""
    def read(folder, name):
        return list(map(json.loads, (folder / f"{name}.jsonl").read_bytes().splitlines()))

    prefix = "topics" if suite == "ranking" else suite
    inputs = ["extra-inputs"] if suite == "extra" else [f"{prefix}-{s}" for s in ("dev", "test")]
    for name in inputs:
        if (before / f"{name}.jsonl").read_bytes() != (after / f"{name}.jsonl").read_bytes():
            raise ValueError(f"Unpaired questions in {name}")

    if suite == "ranking":
        def ranks(folder):
            return {(r["layout"], r["method"], r["id"]): (r["first"], r["rank"])
                    for r in read(folder, "ranks")}

        prior, current = ranks(before), ranks(after)
        if not prior.keys() <= current.keys():
            raise ValueError("A previous ranking condition is missing")
        changes = [key for key, result in prior.items() if current[key] != result]
        print("Paired ranking", len(prior), "changed", len(changes), flush=True)
        (after / "ranking-changes.json").write_text(json.dumps(changes))
        return
    old = read(before, f"{suite}-results")
    new = read(after, f"{suite}-results")
    if [r["id"] for r in old] != [r["id"] for r in new]:
        raise ValueError(f"Unpaired {suite} outputs")
    if suite == "extra":
        pairs = pd.DataFrame(new)[["id", "kind", "correct"]].copy()
        pairs["previous"] = [row["correct"] for row in old]
        report = pairs.groupby("kind").agg(n=("id", "size"), before=("previous", "sum"),
                                            after=("correct", "sum")).reset_index()
        write_report(after, "before-after", report)
    else:
        fields = ["correct"] if suite == "lookup" else ["question", "inventory", "status", "citations", "review"]
        changes = [x["id"] for x, y in zip(old, new, strict=True) if any(x[k] != y[k] for k in fields)]
        print("Paired", suite, len(old), "changed", len(changes), flush=True)
        (after / f"{suite}-changes.json").write_text(json.dumps(changes))


def report(folder, suite, cases, results):
    data = pd.DataFrame(results)
    if suite == "ranking":
        for by in ([], ["lang"], ["split"], ["product"]):
            table = data.groupby(["layout", "method"] + by)[METRICS].mean().reset_index()
            write_report(folder, "ranking-" + (by[0] if by else "all"), table)
    elif suite == "application":
        detail = list(retrieval_rows(cases, results))
        save(folder / "retrieval.jsonl", detail)
        metrics = pd.DataFrame(detail).groupby(["k", "stage"], sort=False).agg(
            questions=("id", "size"), required=("required", "sum"), returned=("returned", "sum"),
            hits=("hits", "sum"), exact=("exact", "sum")).reset_index()
        metrics["precision"] = metrics.hits / metrics.returned
        metrics["recall"] = metrics.hits / metrics.required
        write_report(folder, "retrieval", metrics)
        data["product"] = data.id.map({q["id"]: q["product"] for q in cases})
        for by in ("kind", "split", "lang", "product", "origin"):
            table = data.groupby(by).agg(n=("exact", "size"), exact=("exact", "sum"),
                required=("required", "sum"), top20=("shortlisted", "sum"), correct=("correct", "sum"),
                links=("links", "sum"), pending=("pending", "sum")).reset_index()
            write_report(folder, "app-" + by, table)
    else:
        group = "product" if suite == "lookup" else "kind"
        counts = data.groupby([group, "lang"]).correct.agg(["sum", "size"]).reset_index()
        write_report(folder, suite, counts)


def run(folder, device, suite, size, before=None):
    folder.mkdir(parents=True, exist_ok=True)
    source, corpus, cases, lookups = prepare(folder)
    groups = dict(application=cases, lookup=lookups, ranking=list(topics(source, corpus)),
                  extra=list(extra_cases(cases)))
    questions = groups[suite]
    if (len({q["id"] for q in questions}) != len(questions)
            or {(q["product"], q["lang"]) for q in questions} != {(p, lang) for p in NAMES for lang in ("en", "vi")}):
        raise ValueError(f"Incomplete or duplicate {suite} queries")
    if suite == "extra":
        save(folder / "extra-inputs.jsonl", questions)
    with TemporaryDirectory() as tmp, closing(QdrantClient(":memory:")) as db:
        work = Path(tmp)
        raw = work / "raw"
        copytree(source / "catalog-v1/raw", raw)
        settings = configure(raw, work, MODEL, device)
        process_data(settings=settings)
        retriever = RetrievalProbe if suite == "application" else ObservedRetriever
        engine = retriever(settings, client=db, snapshot_paths=processed_snapshot_paths(settings))
        if set(engine.records) != set(corpus):
            raise ValueError("Incomplete corpus")
        if suite in ("application", "extra"):
            bundle = prepare_index_input(settings.chunks_data_dir, settings)
            count = push_index_input(bundle, settings, client=db, require_new_collection=True)
            if count != len(engine.chunks):
                raise ValueError("Incomplete vector index")
        print("Source", len(corpus), "records", len(engine.chunks), "chunks", flush=True)
        output = folder / "batches"
        if suite == "ranking":
            results = list(rank_all(raw, engine, questions, device, output, size))
        else:
            runners = {"lookup": lambda part: check_ids(engine, part),
                       "extra": lambda part: check_routes(engine, part),
                       "application": lambda part: trace_retrieval(engine, part)}
            results = list(batches(questions, size, runners[suite], output, suite))
        name = "ranks" if suite == "ranking" else f"{suite}-results"
        save(folder / f"{name}.jsonl", results)
        if before:
            compare_runs(before, folder, suite)
        report(folder, suite, cases, results)
        print("Verified suite", suite, len(questions), "questions", len(results), "results", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--device", default="cuda:0")
    parser.add_argument("--suite", required=True, choices=("extra", "lookup", "application", "ranking"))
    parser.add_argument("--batch-size", type=int, default=20)
    parser.add_argument("--before", type=Path, help="Previous full run with the same input questions")
    args = parser.parse_args()
    run(args.output, args.device, args.suite, args.batch_size, args.before)

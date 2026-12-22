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
                   resolved=parsed.get("version"))


def check_ids(engine, lookups):
    for q in lookups:
        matches = engine.search(q["question"]).results
        cid, = q["expected"]
        good = bool(matches and matches[0].vulnerability_id == cid and matches[0].source_url == DETAIL + cid
                    and matches[0].payload["product_id"] == q["product"])
        yield dict(id=q["id"], product=q["product"], lang=q["lang"], split=q["split"], correct=good)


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

def rank_all(raw, engine, questions, device):
    for layout, docs in ranking_inputs(raw, engine):
        methods = ["BM25", "Dense", "Hybrid"]
        if layout == "chunks":
            methods += [m + " + rerank" for m in methods]
        locks = {(BUDGET, "none" if m.startswith("BM25") else MODEL, m, K) for m in methods}
        # Keep the encoder's native input limit for unbroken documents.
        results = list(evaluate(questions, docs, BUDGET, device, locks))
        if {(r["method"], r["id"]) for r in results} != {
            (m, q["id"]) for m in methods for q in questions
        } or len(results) != len(methods) * len(questions):
            raise ValueError("Incomplete document ranking")
        for r in results:
            yield {**r, "layout": layout, "documents": len(docs)}


def write_report(folder, name, frame):
    frame.to_json(folder / f"{name}.json", orient="records", indent=2)
    print(name, frame.round(4).to_string(index=False), flush=True)


def evaluate_all(folder, device):
    folder.mkdir(parents=True, exist_ok=True)
    source, corpus, cases, lookups = prepare(folder)
    questions = list(topics(source, corpus))
    extras = list(extra_cases(cases))
    cohorts = dict(application=cases, lookup=lookups, topic=questions, extra=extras)
    for label, group in cohorts.items():
        if (len({q["id"] for q in group}) != len(group)
                or {(q["product"], q["lang"]) for q in group} != {(p, lang) for p in NAMES for lang in ("en", "vi")}):
            raise ValueError(f"Incomplete or duplicate {label} queries")
    save(folder / "extra-inputs.jsonl", extras)
    with TemporaryDirectory() as tmp, closing(QdrantClient(":memory:")) as db:
        work = Path(tmp)
        raw = work / "raw"
        copytree(source / "catalog-v1/raw", raw)
        settings = configure(raw, work, MODEL, device)
        process_data(settings=settings)
        bundle = prepare_index_input(settings.chunks_data_dir, settings)
        count = push_index_input(bundle, settings, client=db, require_new_collection=True)
        engine = ObservedRetriever(settings, client=db, snapshot_paths=processed_snapshot_paths(settings))
        if set(engine.records) != set(corpus) or count != len(engine.chunks):
            raise ValueError("Corpus or index is incomplete")
        print("Index", len(corpus), count, flush=True)
        predictions = list(replay(engine, cases, MODEL))
        exact = list(check_ids(engine, lookups))
        edges = list(check_routes(engine, extras))
        for label, results in (("application", predictions), ("lookup", exact), ("extra", edges)):
            if [r["id"] for r in results] != [q["id"] for q in cohorts[label]]:
                raise ValueError(f"Missing {label} output")
            save(folder / f"{label}-results.jsonl", results)
        app = pd.DataFrame(predictions)
        app["product"] = app.id.map({q["id"]: q["product"] for q in cases})
        for by in ("kind", "split", "lang", "product", "origin"):
            report = app.groupby(by).agg(n=("exact", "size"), exact=("exact", "sum"),
                required=("required", "sum"), top20=("shortlisted", "sum"), correct=("correct", "sum"),
                links=("links", "sum"), pending=("pending", "sum")).reset_index()
            write_report(folder, "app-" + by, report)
        for label, results, group in [("lookup", exact, "product"), ("extra", edges, "kind")]:
            counts = pd.DataFrame(results).groupby([group, "lang"]).correct.agg(["sum", "size"]).reset_index()
            write_report(folder, label, counts)
        ranks = list(rank_all(raw, engine, questions, device))
        save(folder / "ranks.jsonl", ranks)
        grouped = pd.DataFrame(ranks)
        for by in ([], ["lang"], ["split"], ["product"]):
            table = grouped.groupby(["layout", "method"] + by)[METRICS].mean().reset_index()
            write_report(folder, "ranking-" + (by[0] if by else "all"), table)
        sizes = {name: len(rows) for name, rows in cohorts.items()}
        (folder / "coverage.json").write_text(json.dumps(sizes, indent=2))
        print("Verified", sizes, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--device", default="cuda:0")
    args = parser.parse_args()
    evaluate_all(args.output, args.device)

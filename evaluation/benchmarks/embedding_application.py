"""Replay the three Dev-selected profiles through the release-list application."""
import argparse
from contextlib import closing
from dataclasses import replace
import gc
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from time import perf_counter

from huggingface_hub import snapshot_download
import pandas as pd
from qdrant_client import QdrantClient

from config.settings import ChunkOptions, Settings
from data.nt539.end_to_end.retrieve import clock, inventory
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.process import process_data, processed_snapshot_paths
from evaluation.bilingual import DETAIL, prepare, save
from evaluation.bilingual_application import score_answer
from evaluation.retrieval_ranking_comparison import ENCODERS
from rag.generation.pipeline import RAG
from rag.retrieval.retriever import Retriever

# Notebook 02 locked these three choices on Dev before the application run.
FINALISTS = {"MiniLM": 128, "E5-base": 256, "BGE-M3": 384}


class ObservedRetriever(Retriever):
    """Keep the production shortlist for diagnostics without changing the matcher."""
    def _inventory_priorities(self, query, limit):
        self.shortlist = super()._inventory_priorities(query, limit)
        return self.shortlist


def export_index(output, settings, index, repo):
    """Export public data only. Resolve the GPU cache path to its canonical Hub ID."""
    folder = output / "deployment"
    folder.mkdir(exist_ok=True)
    copytree(settings.processed_data_dir, folder / "processed", dirs_exist_ok=True)
    file = folder / "processed/manifest.json"
    manifest = json.loads(file.read_bytes())
    manifest["chunking"]["tokenizer"] = repo
    file.write_text(json.dumps(manifest, indent=2), encoding="utf8")
    for point in index.points:
        point.payload["embedding_model"] = repo
    portable = index.model_copy(update={"embedding_model": repo})
    (folder / "points.json").write_text(portable.model_dump_json(), encoding="utf8")


def configure(raw, work, name, device):
    repo, revision, document, query = ENCODERS[name]
    local = snapshot_download(repo, revision=revision, allow_patterns=[
        "*.json", "*.model", "*.txt", "model.safetensors", "pytorch_model.bin"],
        ignore_patterns=["onnx/*", "openvino/*", "imgs/*"], max_workers=3)
    return Settings(
        raw_data_dir=raw, processed_data_dir=work / "processed", curated_data_dir=work / "curated",
        embedding_provider="local", embedding_model=local, embedding_device=device,
        embedding_document_prefix=document, embedding_query_prefix=query, embedding_batch_size=16,
        chunking=ChunkOptions(max_tokens=FINALISTS[name]), min_score=0, top_k=20,
        qdrant_collection="local_study", rag_retrieval_mode="hybrid_structured",
        rag_reranker="cross_encoder", rag_scope_model="", collector_url="", collector_snapshot_file=None,
    )


def replay(engine, cases, name):
    settings = engine.settings
    for row in cases:
        engine.shortlist = {}
        app = RAG(settings, retriever=engine, summarize_structured=False,
                  frozen_inventory=inventory(row["inventory"]), inventory_reference_time=clock)
        start = perf_counter()
        answer = app.ask(row["question"])
        ms = (perf_counter() - start) * 1000
        expected = set(row["expected"])
        confirmed = set(answer["affected_cves"])
        candidates = answer.get("unverified_cve_candidates", [])
        pending = {c["vulnerability_id"] for c in candidates if c["status"] == "unverified_conditions"}
        if confirmed & pending or any(c["url"] != DETAIL + c["vulnerability_id"] for c in candidates):
            raise ValueError("Review and confirmation must remain separate and attributable")
        yield dict(encoder=name, budget=FINALISTS[name], id=row["id"], split=row["split"], lang=row["lang"],
                   origin=row["origin"], kind=row["kind"], status=answer["status"], ms=ms,
                   shortlisted=len(expected.intersection(engine.shortlist)), pending=len(expected & pending),
                   extra_pending=len(pending - expected), **score_answer(row, answer),
                   accounted=int(confirmed | pending == expected and row["status"] == "answered"),
                   question=row["question"], inventory=row["inventory"], answer=answer["answer"],
                   citations=answer["citations"], review=candidates)


def measure(raw, work, output, corpus, cases, name, device, export):
    settings = configure(raw, work, name, device)
    start = perf_counter()
    process_data(settings=settings)
    prepared = prepare_index_input(settings.chunks_data_dir, settings)
    elapsed = perf_counter() - start
    with closing(QdrantClient(":memory:")) as db:
        count = push_index_input(prepared, settings, client=db, require_new_collection=True)
        engine = ObservedRetriever(settings, client=db, snapshot_paths=processed_snapshot_paths(settings))
        if set(engine.records) != set(corpus) or count != len(engine.chunks):
            raise ValueError("Application data differs from the frozen source coverage")
        # Warm both encoders before measuring latency. Use a Dev query for the warm-up.
        warmup = next(r for r in cases if r["split"] == "dev" and r["kind"] == "list")
        list(replay(engine, [warmup], name))
        print("Index", name, count, prepared.vector_size, flush=True)
        rows = list(replay(engine, cases, name))
        if name == export:
            export_index(output, settings, prepared, ENCODERS[name][0])
    return rows, dict(encoder=name, tokens=FINALISTS[name], records=len(corpus), chunks=count,
                      dimensions=prepared.vector_size, vector_mib=count * prepared.vector_size * 4 / 2**20,
                      build_seconds=elapsed)


def run(output, device, export):
    import torch
    root, corpus, cases, _ = prepare(output)
    profiles, rows = [], []
    with TemporaryDirectory() as work:
        raw = Path(work) / "raw"
        copytree(root / "catalog-v1/raw", raw)
        for name in FINALISTS:
            subset, profile = measure(raw, Path(work) / name, output, corpus, cases, name, device, export)
            profiles.append(profile)
            rows.extend(subset)
            gc.collect()
            torch.cuda.empty_cache()
            save(output / "answers.jsonl", rows)
    pd.DataFrame(profiles).to_json(output / "profiles.json", orient="records", indent=2)
    frame = pd.DataFrame(rows)
    if frame.duplicated(["encoder", "id"]).any() or len(frame) != len(cases) * len(FINALISTS):
        raise ValueError("Incomplete paired application run")
    for label, keys in (("overall", ["split", "encoder"]), ("origins", ["split", "encoder", "origin"]),
                        ("languages", ["split", "encoder", "lang"])):
        summary = frame.groupby(keys).agg(
            n=("exact","size"), exact=("exact","sum"), accuracy=("exact","mean"),
            required=("required","sum"), recovered=("recovered","sum"), extras=("extras","sum"),
            links=("links","sum"), correct=("correct","sum"), pending=("pending","sum"),
            extra_pending=("extra_pending","sum"), shortlisted=("shortlisted","sum"),
            median_ms=("ms","median"), accounted_lists=("accounted","sum")).reset_index()
        summary["precision"] = summary.correct / summary.links
        summary["coverage"] = summary.correct / summary.required
        summary["shortlist_recall"] = summary.shortlisted / summary.required
        summary.to_json(output / f"{label}.json", orient="records", indent=2)
        if label == "overall":
            print("Results", summary.round(4).to_string(index=False), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--device", default="cuda:0")
    parser.add_argument("--export", choices=FINALISTS, help="Save a portable public index for one profile")
    args = parser.parse_args()
    run(args.output, args.device, args.export)

"""Run the production scope and version-list pipeline on synthetic, offline inventory."""
import argparse
from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from time import perf_counter

import pandas as pd
from qdrant_client import QdrantClient

from config.settings import ChunkOptions, DEFAULT_PRODUCT_CONFIG, Settings
from data.nt539.end_to_end.qwen35.load_adapter import BASE, load_adapter
from data.nt539.end_to_end.retrieve import Capture, classify, clock, inventory
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.process import rechunk_data, processed_snapshot_paths
from evaluation.bilingual import DETAIL, prepare, save
from evaluation.generation_validation import ADAPTER_REVISION
from rag.generation.pipeline import RAG
from rag.generation.scope import ScopeRouter, resolve_scope
from rag.retrieval.models import SearchBundle
from rag.retrieval.retriever import Retriever, _in_query_scope, _rerank_verified

ARMS = ("Full", "No LLM router", "No matcher", "No reranker", "BM25", "Dense")


class ExperimentRetriever(Retriever):
    """Ablations stay out of the serving path. Only one switch changes per arm."""
    arm = "Full"

    def _hybrid_search(self, question, top_k, product_id, *, allowed_cves=None):
        if self.arm == "BM25":
            return self._bm25_search(question, top_k, product_id, allowed_cves=allowed_cves)
        if self.arm == "Dense":
            return self._dense_search(question, top_k, product_id, allowed_cves=allowed_cves,
                                      per_cve=allowed_cves is not None)
        return super()._hybrid_search(question, top_k, product_id, allowed_cves=allowed_cves)

    def _version_inventory(self, query, limit, *, structured):
        if self.arm != "No matcher":
            return super()._version_inventory(query, limit, structured=structured)
        # Offline negative control. Select distinct candidates with no version decisions.
        allowed = {cid for (p, cid), r in self.records.items()
                   if p == query.product_id and _in_query_scope(r, query)}
        hits = self._hybrid_search(query.original, limit, query.product_id, allowed_cves=allowed)
        return SearchBundle(query, _rerank_verified(query.original, hits, self.settings), [])


def setup(root, temp, db):
    # Rebuild the runtime index separately from the overview-only topic experiment.
    from huggingface_hub import snapshot_download
    from evaluation.retrieval_ranking_comparison import ENCODERS

    repo, revision, _, _ = ENCODERS["MiniLM"]
    path = snapshot_download(repo, revision=revision, allow_patterns=[
        "*.json", "*.model", "*.txt", "model.safetensors", "pytorch_model.bin"])
    copytree(root / "catalog-v1/processed", temp / "processed")
    settings = Settings(product_config_file=DEFAULT_PRODUCT_CONFIG, processed_data_dir=temp / "processed",
                        embedding_provider="local", embedding_model=path, embedding_device="cuda:0",
                        embedding_document_prefix="", embedding_query_prefix="", min_score=0,
                        collector_url="", collector_snapshot_file=None, qdrant_collection="paired",
                        chunking=ChunkOptions(max_tokens=128), rag_scope_model=BASE,
                        rag_retrieval_mode="hybrid_structured", top_k=20, rag_reranker="cross_encoder")
    rechunk_data(settings, from_normalized=True)
    index = prepare_index_input(settings.chunks_data_dir, settings)
    count = push_index_input(index, settings, client=db)
    print("Indexed vectors", count, flush=True)
    return ExperimentRetriever(settings, client=db, snapshot_paths=processed_snapshot_paths(settings))


class RecordedAction:
    def __init__(self, action):
        self.action = action

    def generate_ollama_json(self, *args):
        return json.dumps({"action": self.action})


def route(cases, model, tokenizer):
    prompts = []
    router = ScopeRouter(Capture(prompts), BASE)
    for row in cases:
        router.decide(row["question"], inventory(row["inventory"]), None)
    actions = classify(prompts, model, tokenizer, enable_thinking=False)
    return dict(zip((row["id"] for row in cases), actions, strict=True))


def routed_label(scope, query):
    if scope.action == "search":
        return "version" if query.version else "public_cve"
    return scope.action


def score_answer(row, answer):
    ids = set(answer["affected_cves"])
    expected = set(row["expected"])
    citations = answer["citations"]
    correct = {c["vulnerability_id"] for c in citations
               if c["vulnerability_id"] in expected and c["url"] == DETAIL + c["vulnerability_id"]}
    return dict(exact=int(answer["status"] == row["status"] and ids == expected),
                links=len(citations), correct=len(correct), required=len(expected),
                recovered=len(ids & expected), extras=len(ids - expected))


def evaluate(cases, actions, engine, folder):
    settings = engine.settings
    scored, traces, routes = [], [], []
    for index, row in enumerate(cases):
        if index % 50 == 0:
            print("Progress", index, "/", len(cases), flush=True)
        key = row["id"]
        observed = inventory(row["inventory"])
        action = actions[key]
        query = engine.parse(row["question"], use_default_product=False)
        for mode, pred in (("LLM", action), ("Rules", None), ("LLM + rules", action)):
            output = pred if mode == "LLM" else routed_label(resolve_scope(query, pred, observed, None), query)
            routes.append(dict(id=key, mode=mode, kind=row["kind"], lang=row["lang"],
                               actual=output, expected=row["action"], correct=int(output == row["action"])))
        if row["kind"] == "lookup":
            continue
        for arm in ARMS:
            engine.arm = arm
            engine.settings = replace(settings, rag_scope_model="" if arm == "No LLM router" else BASE,
                                      rag_reranker="none" if arm == "No reranker" else "cross_encoder")
            rag = RAG(engine.settings, retriever=engine, summarize_structured=False, frozen_inventory=observed,
                      inventory_reference_time=clock)
            if rag.scope_router:
                rag.scope_router.client = RecordedAction(action)
            before = perf_counter()
            out = rag.ask(row["question"])
            elapsed = (perf_counter() - before) * 1000
            scored.append(dict(id=key, lang=row["lang"], kind=row["kind"], origin=row["origin"],
                               arm=arm, status=out["status"], ms=elapsed, **score_answer(row, out)))
            if arm == "Full":
                traces.append(dict(id=key, action=action, version=out.get("parsed_query", {}).get("version"),
                                   **{k: out[k] for k in ("status", "answer", "citations")}))
    save(folder / "routes.jsonl", routes)
    save(folder / "answers.jsonl", traces)
    save(folder / "ablations.jsonl", scored)
    df = pd.DataFrame(scored)
    for key, group in (("overall", ["arm"]), ("language", ["arm", "lang"]),
                       ("source", ["arm", "origin"])):
        summary = df.groupby(group).agg(n=("exact", "size"), exact=("exact", "sum"),
                                        accuracy=("exact", "mean"), correct=("correct", "sum"),
                                        links=("links", "sum"), recovered=("recovered", "sum"),
                                        required=("required", "sum"), extras=("extras", "sum"),
                                        median_ms=("ms", "median")).reset_index()
        summary["recall"] = summary.recovered / summary.required
        summary["precision"] = summary.correct / summary.links
        summary["coverage"] = summary.correct / summary.required
        summary.to_json(folder / f"{key}.json", orient="records", indent=2)
        if key == "overall":
            print("Results", summary.round(4).to_string(index=False), flush=True)
    routes = pd.DataFrame(routes)
    routes["task"] = routes.kind.eq("lookup").map({True: "Exact ID", False: "Application"})
    summary = routes.groupby(["task", "mode", "lang"]).correct.agg(["size", "sum", "mean"]).reset_index()
    summary.to_json(folder / "router.json", orient="records", indent=2)
    print("Router results", summary.to_string(index=False), flush=True)


def run(folder):
    root, _, app, lookup = prepare(folder)
    cases = [r for r in app + lookup if r["split"] == "test"]
    tokenizer, model = load_adapter("sft", revision=ADAPTER_REVISION, device="cuda:0")
    model.eval()
    with model.disable_adapter():
        actions = route(cases, model, tokenizer)
    save(folder / "actions.jsonl", [dict(id=k, action=v) for k, v in actions.items()])
    del model
    import torch
    torch.cuda.empty_cache()
    with TemporaryDirectory() as temp, closing(QdrantClient(":memory:")) as db:
        engine = setup(root, Path(temp), db)
        evaluate(cases, actions, engine, folder)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args().output)

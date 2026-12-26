"""Route the inventory-batch questions with rules only and, on a GPU, with the Qwen3.5-2B router.

Each question runs against the Collector snapshot of its own batch. The script records the raw router
action and the final backend decision separately, then scores status, route and per-device handling.
With --summary, the router run with examples also lets Qwen write the list summary, so every box of
the architecture runs: inventory, LLM router, hybrid retrieval, reranking, prompt and answer.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory

from huggingface_hub import snapshot_download
from qdrant_client import QdrantClient

from config.settings import DEFAULT_PRODUCT_CONFIG, ChunkOptions, Settings
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.process import process_data, processed_snapshot_paths
from evaluation.bilingual import snapshot as catalog_snapshot
from evaluation.inventory_routing import build_cases, inventory, reference_time
from rag.generation.pipeline import RAG
from rag.generation.scope import ScopeRouter
from rag.retrieval.retriever import Retriever

MINILM = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
MINILM_REVISION = "e8f8c211226b894fcb81acc59f3b34ba3efd5f42"
# The served profile: E5-base, 256 tokens, with the E5 prefixes.
ENCODERS = {
    "minilm": (MINILM, MINILM_REVISION, "", "", 128),
    "e5": ("intfloat/multilingual-e5-base", "d128750597153bb5987e10b1c3493a34e5a4502a", "passage: ", "query: ", 256),
}
ADAPTER_REVISION = "08205f19d50ec103aa0198aa5309d4ee3416e0a9"
CATEGORY = {"answered": "checked", "insufficient_evidence": "checked", "incomplete": "incomplete",
            "no_service": "incomplete", "unsupported_product": "unsupported"}


class _Capture:
    def __init__(self, messages):
        self.messages = messages

    def generate_ollama_json(self, system, user, model, schema):
        self.messages.append([dict(role="system", content=system), dict(role="user", content=user)])
        return '{"action":"clarify"}'


class _Fixed:
    def __init__(self, action):
        self.action = action

    def generate_ollama_json(self, system, user, model, schema):
        return json.dumps(dict(action=self.action))


class _Summary:
    """Qwen writes the optional list summary, as the served LLM does."""

    def __init__(self, model, tokenizer):
        self.model, self.tokenizer = model, tokenizer

    def generate(self, system, user, provider=None):
        from data.nt539.end_to_end.qwen35.load_adapter import answer

        with self.model.disable_adapter():
            return answer(self.tokenizer, self.model, [dict(role="system", content=system),
                                                       dict(role="user", content=user)])


def observed(out: dict) -> dict:
    """Reduce an API response to the routing outcome."""
    result = dict(status=out["status"], reason=out.get("routing_reason") or out.get("inventory_status"))
    if out.get("summary_status"):
        result.update(summary_status=out["summary_status"], summary=out.get("model_summary"))
    if out.get("answer_format") == "structured_fleet":
        result.update(route="fleet", devices={d["device_id"]: CATEGORY[d["status"]] for d in out["devices"]},
                      device_cves={d["device_id"]: sorted(d["affected_cves"]) for d in out["devices"]
                                   if CATEGORY[d["status"]] == "checked"})
    elif out.get("device"):
        category = "unsupported" if out.get("routing_reason") == "unsupported_product" else "checked"
        result.update(route="device", devices={out["device"]["device_id"]: category})
    elif out.get("inventory_status") == "incomplete":
        result.update(route="device", devices={host: "incomplete" for host in out.get("candidate_device_ids", [])})
    elif out.get("parsed_query", {}).get("version") and out["status"] in {"answered", "insufficient_evidence"}:
        query = out["parsed_query"]
        result.update(route="version", release=f"{query['product_id']} {query['version']}")
    else:
        result.update(route="stop")
    result["affected"] = len(out.get("affected_cves") or [])
    return result


def expected_action(expected: dict) -> str:
    """The router label that the written instruction asks for."""
    if expected["route"] == "fleet":
        return "multiple"
    if expected["route"] in {"device", "version"}:
        return expected["route"]
    return "clarify" if expected["status"] == "clarification_needed" else "out_of_scope"


def correct(expected: dict, actual: dict) -> dict:
    checks = dict(status=expected["status"] == actual["status"], route=expected["route"] == actual["route"])
    if "devices" in expected:
        checks["devices"] = expected["devices"] == actual.get("devices")
    if "release" in expected:
        checks["release"] = expected["release"] == actual.get("release")
    return checks


def run_mode(name, cases, settings, engine, actions=None, llm=None):
    rows = []
    for i, case in enumerate(cases):
        app = RAG(settings, retriever=engine, llm=llm, summarize_structured=llm is not None,
                  inventory_reference_time=reference_time(case), frozen_inventory=inventory(case["inventory"]))
        if actions is not None:
            app.scope_router.client = _Fixed(actions[i])
        actual = observed(app.ask(case["question"], top_k=settings.top_k))
        checks = correct(case["expected"], actual)
        rows.append(dict(mode=name, id=case["id"], batch=case["batch"], language=case["language"],
                         question=case["question"], router_action=None if actions is None else actions[i],
                         expected_action=expected_action(case["expected"]),
                         expected=case["expected"], actual=actual, checks=checks, correct=all(checks.values()),
                         relabelled=case.get("relabelled", False)))
    return rows


def fleet_consistency(cases, rows, settings, engine):
    """Each device in a fleet answer must list the same CVEs as a question about that device alone."""
    cache, checked, mismatches = {}, 0, []
    for case, row in zip(cases, rows, strict=True):
        filtered = any(word in case["question"] for word in ("HIGH", "CVE-"))
        for host, cves in row["actual"].get("device_cves", {}).items():
            if filtered:
                continue  # A filter narrows the fleet list, so compare only unfiltered questions.
            key = (case["batch"], host)
            if key not in cache:
                app = RAG(settings, retriever=engine, summarize_structured=False,
                          inventory_reference_time=reference_time(case), frozen_inventory=inventory(case["inventory"]))
                cache[key] = sorted(app.ask(f"Which published vulnerabilities affect {host}?",
                                            top_k=settings.top_k)["affected_cves"])
            checked += 1
            if cache[key] != cves:
                mismatches.append(dict(id=case["id"], device=host, fleet=len(cves), single=len(cache[key])))
    return dict(device_lists_compared=checked, mismatches=mismatches)


def summarize(rows):
    table = {}
    for mode in list(dict.fromkeys(row["mode"] for row in rows)):
        selected = [row for row in rows if row["mode"] == mode]
        groups = Counter()
        totals = Counter()
        for row in selected:
            group = "legacy" if row["id"].startswith("legacy/") else row["batch"]
            totals[group] += 1
            groups[group] += row["correct"]
        labelled = [row for row in selected if row["router_action"] is not None]
        if labelled:
            table.setdefault("router_labels", {})[mode] = dict(
                correct=sum(row["router_action"] == row["expected_action"] for row in labelled),
                total=len(labelled),
                confusion=dict(Counter(f"{row['expected_action']}->{row['router_action']}" for row in labelled
                                       if row["router_action"] != row["expected_action"])))
        table[mode] = dict(correct=sum(row["correct"] for row in selected), total=len(selected),
                           by_batch={k: f"{groups[k]}/{totals[k]}" for k in totals},
                           errors=[row["id"] for row in selected if not row["correct"]])
    return table


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--router", action="store_true", help="Also route with Qwen3.5-2B on a GPU")
    parser.add_argument("--encoder", choices=sorted(ENCODERS), default="e5")
    parser.add_argument("--summary", action="store_true", help="With --router, let Qwen write list summaries")
    args = parser.parse_args()
    args.out = args.out.resolve()
    cases = build_cases()
    import torch

    device = "cuda:0" if torch.cuda.is_available() else "cpu"
    repo, revision, passage, query, tokens = ENCODERS[args.encoder]
    embedding = snapshot_download(repo, revision=revision,
                                  ignore_patterns=["onnx/*", "openvino/*", "*.h5", "*.ot", "tf_model.*"])
    with TemporaryDirectory() as work, closing(QdrantClient(":memory:")) as db:
        folder = Path(work)
        # The six-product catalog (349 records) pinned on Hugging Face, so every catalog product in an
        # inventory has published records to match.
        raw = folder / "raw"
        copytree(catalog_snapshot(releases=True) / "catalog-v1/raw", raw)
        rules = Settings(product_config_file=DEFAULT_PRODUCT_CONFIG, raw_data_dir=raw,
                         processed_data_dir=folder / "processed", curated_data_dir=folder / "curated",
                         embedding_provider="local", embedding_model=embedding, embedding_device=device,
                         embedding_document_prefix=passage, embedding_query_prefix=query, min_score=0,
                         collector_url="", collector_snapshot_file=None, qdrant_collection="routing",
                         chunking=ChunkOptions(max_tokens=tokens), rag_scope_model="",
                         rag_retrieval_mode="hybrid_structured", top_k=20, rag_reranker="cross_encoder")
        process_data(settings=rules)
        count = push_index_input(prepare_index_input(rules.chunks_data_dir, rules), rules, client=db,
                                 require_new_collection=True)
        engine = Retriever(rules, client=db, snapshot_paths=processed_snapshot_paths(rules))
        print("Knowledge base", dict(Counter(key[0] for key in engine.records)), "points", count,
              "encoder", args.encoder, flush=True)
        rows = run_mode("rules", cases, rules, engine)
        print("rules", sum(r["correct"] for r in rows), "/", len(rows), flush=True)
        consistency = fleet_consistency(cases, rows, rules, engine)
        print("Fleet consistency", consistency, flush=True)
        if args.router:
            from data.nt539.end_to_end.qwen35.load_adapter import BASE, load_adapter
            from data.nt539.end_to_end.retrieve import classify

            tokenizer, model = load_adapter("sft", revision=ADAPTER_REVISION, device=device)
            routed = replace(rules, rag_scope_model=BASE)
            router_messages = {}
            for name, few_shot in (("qwen_instruction", False), ("qwen_examples", True)):
                messages = []
                capture = ScopeRouter(_Capture(messages), BASE)
                for case in cases:
                    capture.decide(case["question"], inventory(case["inventory"]), None, few_shot=few_shot)
                with model.disable_adapter():
                    actions = classify(messages, model, tokenizer, enable_thinking=False)
                llm = _Summary(model, tokenizer) if args.summary and few_shot else None
                rows += run_mode(name, cases, routed, engine, actions, llm)
                router_messages[name] = messages[:2]
                print(name, sum(r["correct"] for r in rows if r["mode"] == name), "/", len(cases), flush=True)
    summary = summarize(rows)
    summary["fleet_consistency"] = consistency
    print(json.dumps(summary, ensure_ascii=False, indent=1), flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "routing.jsonl").open("w", encoding="utf-8") as file:
        for row in rows:
            file.write(json.dumps(row, ensure_ascii=False) + "\n")
    if args.router:
        (args.out / "router_messages.json").write_text(
            json.dumps(router_messages, ensure_ascii=False, indent=1), encoding="utf-8")
    (args.out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()

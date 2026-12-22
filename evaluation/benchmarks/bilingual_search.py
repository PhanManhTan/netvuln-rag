"""Select the document search configuration on Dev and then score locked methods on Test."""
import argparse
from collections import defaultdict
import gc
from pathlib import Path
from time import perf_counter

from huggingface_hub import snapshot_download
import numpy as np
import pandas as pd

from config.settings import ChunkOptions
from data_pipeline.chunker import create_chunks
from evaluation.bilingual import freeze, records, save, snapshot, topics
from evaluation.retrieval_ranking_comparison import ENCODERS
from rag.retrieval.bm25 import BM25Index
from rag.retrieval.retriever import RRF_RANK_OFFSET, _cross_encoder

MODELS = ("MiniLM", "E5-base", "BGE-M3")
DEPTHS = (1, 5, 10, 20)
CONFIG = ["tokens", "encoder", "method", "depth"]
METRICS = ["hit1", "hit5", "recall5", "mrr5"]


def load_encoder(name, device):
    from sentence_transformers import SentenceTransformer
    repo, revision, _, _ = ENCODERS[name]
    model = snapshot_download(repo, revision=revision, allow_patterns=[
        "*.json", "*.model", "*.txt", "model.safetensors", "pytorch_model.bin",
    ], ignore_patterns=["onnx/*", "openvino/*", "imgs/*"], max_workers=3)
    return SentenceTransformer(model, device=device)


def make_chunks(corpus, tokenizer, limit):
    options = ChunkOptions(sections=("overview",), max_tokens=limit)

    def length(text):
        return len(tokenizer.encode(text, add_special_tokens=True, truncation=False))

    chunks = [chunk for key in sorted(corpus)
              for chunk in create_chunks(corpus[key], options=options, count_tokens=length)]
    if {c.record_id for c in chunks} != {r.record_id for r in corpus.values()}:
        raise ValueError("Record coverage changed")
    if any(length(c.text) > limit for c in chunks):
        raise ValueError("Chunk budget exceeded")
    return chunks


def score(ids, expected):
    """Count each advisory once, even when several of its chunks are ranked."""
    docs = list(dict.fromkeys(ids))
    targets = set(expected)
    rank = next((i for i, cid in enumerate(docs, 1) if cid in targets), None)
    return dict(first=docs[0] if docs else None, rank=rank, hit1=int(rank == 1),
                hit5=int(bool(rank and rank <= 5)), recall5=len(targets.intersection(docs[:5])) / len(targets),
                mrr5=1 / rank if rank and rank <= 5 else 0)


def fuse(lexical, dense, k):
    weights = defaultdict(float)
    for order in (lexical, dense):
        for rank, idx in enumerate(order[:max(3*k, 10)], 1):
            weights[idx] += 1 / (RRF_RANK_OFFSET + rank)
    return sorted(weights, key=weights.get, reverse=True)[:k]


def choose(dev):
    """Lock by average bilingual first rank, then early hits, coverage and smaller pools."""
    if set(dev["split"]) != {"dev"}:
        raise ValueError("Selection accepts Dev scores only")
    table = dev.groupby(CONFIG + ["lang"])[METRICS].mean().groupby(CONFIG).mean().reset_index()
    return table.sort_values(["hit1", "mrr5", "recall5", "depth", "tokens", "encoder", "method"],
                             ascending=[False, False, False, True, False, True, True])


def encode(model, texts, prefix):
    return model.encode([prefix + t for t in texts], batch_size=32,
                        normalize_embeddings=True, show_progress_bar=False)


def evaluate(cases, chunks, limit, device, locks=None, *, include_top5=False):
    """Encode in batches. Only the question and product reach ranking. No gold-dependent filters."""
    import torch
    by_product = defaultdict(list)
    for idx, chunk in enumerate(chunks):
        by_product[chunk.product_id].append(idx)
    texts = [c.text for c in chunks]
    questions = [q["question"] for q in cases]
    index = BM25Index(texts)
    lexical = []
    for row in cases:
        values = index.scores(row["question"])
        lexical.append(sorted((i for i in by_product[row["product"]] if values[i] > 0),
                              key=values.__getitem__, reverse=True))
    cached = {}
    for name in ("none", *MODELS):
        choices = [(method, k) for base in (["BM25"] if name == "none" else ["Dense", "Hybrid"])
                   for method in (base, base + " + rerank") for k in DEPTHS
                   if locks is None or (limit, name, method, k) in locks]
        if not choices:
            continue
        if name != "none":
            model = load_encoder(name, device)
            _, _, passage, query = ENCODERS[name]
            start = perf_counter()
            matrix = encode(model, questions, query) @ encode(model, texts, passage).T
            print("Encoded", name, limit, len(texts), round(perf_counter() - start, 2), "s", flush=True)
            del model
            gc.collect()
            torch.cuda.empty_cache()
        for i, case in enumerate(cases):
            product = case["product"]
            lex = lexical[i]
            dense = [] if name == "none" else sorted(by_product[product], key=matrix[i].__getitem__, reverse=True)
            for method, k in choices:
                if method.startswith("BM25"):
                    order = lex[:k]
                elif method.startswith("Dense"):
                    order = dense[:k]
                else:
                    order = fuse(lex, dense, k)
                cached[i, name, method, k] = order
    # One cross-encoder score per unique question/chunk pair is sufficient for every candidate pool.
    pairs = sorted({(i, idx) for (i, _, method, _), ranked in cached.items()
                    if method.endswith("rerank") for idx in ranked})
    ce_scores = {}
    if pairs:
        reranker = _cross_encoder(device, None)
        values = reranker.predict([(questions[i], texts[idx]) for i, idx in pairs],
                                  batch_size=32, show_progress_bar=False)
        ce_scores = dict(zip(pairs, values, strict=True))
    for (i, name, method, k), ranked in cached.items():
        if method.endswith("rerank"):
            ranked = sorted(ranked, key=lambda idx: ce_scores[i, idx], reverse=True)
        case = cases[i]
        docs = [chunks[j].vulnerability_id for j in ranked]
        result = dict(id=case["id"], product=case["product"], split=case["split"], lang=case["lang"],
                      tokens=limit, encoder=name, method=method, depth=k, **score(docs, case["expected"]))
        if include_top5:
            first_chunk = {}
            for cid, j in zip(docs, ranked, strict=True):
                first_chunk.setdefault(cid, getattr(chunks[j], "chunk_id", None))
            result["top5"] = [dict(cve=cid, chunk=first_chunk[cid]) for cid in list(first_chunk)[:5]]
        yield result


def run(folder, device):
    import torch
    root = snapshot()
    corpus = records(root)
    rows = freeze(topics(root, corpus), folder, "topics")
    mini = load_encoder("MiniLM", device)
    chunks = {n: make_chunks(corpus, mini.tokenizer, n) for n in (96, 128)}
    del mini
    torch.cuda.empty_cache()
    print("Records", len(corpus), "Chunks", {n: len(v) for n, v in chunks.items()}, flush=True)
    dev_cases = [row for row in rows if row["split"] == "dev"]
    dev = pd.DataFrame([r for n, docs in chunks.items() for r in evaluate(dev_cases, docs, n, device)])
    board = choose(dev)
    board.to_json(folder / "dev.json", orient="records", indent=2)
    # Compare all six methods fairly, using each method's own preselected configuration.
    locked = board.drop_duplicates("method")
    locked.to_json(folder / "locked.json", orient="records", indent=2)
    print("Selected", locked.to_string(index=False), flush=True)
    configs = set(locked[CONFIG].itertuples(index=False, name=None))
    test_cases = [row for row in rows if row["split"] == "test"]
    results = [r for n, docs in chunks.items() if n in set(locked.tokens)
               for r in evaluate(test_cases, docs, n, device, configs)]
    save(folder / "test-predictions.jsonl", results)
    test = pd.DataFrame(results)
    if len(test) != len(test_cases) * len(locked) or test.duplicated(["id", "method"]).any():
        raise ValueError("Unpaired test results")
    report = test.groupby(CONFIG + ["lang"])[METRICS].mean().reset_index()
    report.to_json(folder / "test.json", orient="records", indent=2)
    print("Results", report.round(4).to_string(index=False), flush=True)
    for stage, frame in (("dev", dev), ("test", test)):
        frame.groupby(CONFIG + ["product", "lang"])[METRICS].mean().reset_index().to_json(
            folder / f"{stage}-by-product.json", orient="records")
    dev.groupby(CONFIG + ["lang"])[METRICS].mean().reset_index().to_json(
        folder / "dev-by-language.json", orient="records")
    import matplotlib.pyplot as plt
    scores = report.pivot(index="method", columns="lang", values="hit1").loc[locked.method]
    ax = scores.plot.barh(color=["#15736a", "#4270ad"], figsize=(8, 4), width=.76)
    for bars in ax.containers:
        ax.bar_label(bars, fmt="%.2f", padding=3)
    ax.set(xlim=(0, 1.12), ylabel="", xlabel="Hit@1", title="First document correct on held-out topic pairs")
    ax.legend(loc="lower right", title=None)
    ax.invert_yaxis()
    plt.tight_layout()
    plt.savefig(folder / "search.png", dpi=160)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--device", default="cuda")
    args = parser.parse_args()
    run(args.output, args.device)

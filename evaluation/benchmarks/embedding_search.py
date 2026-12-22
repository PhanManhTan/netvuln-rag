"""Compare native chunk budgets on Dev, then evaluate a locked profile per encoder."""
import argparse
from pathlib import Path

import pandas as pd

from evaluation.bilingual import freeze, records, save, snapshot, topics
from evaluation.bilingual_search import METRICS, evaluate
from evaluation.embedding_chunks import BUDGETS, native_tokenizer, split_records, token_counter
from evaluation.retrieval_ranking_comparison import ENCODERS

DEPTH = 20
METHODS = ("BM25", "Dense", "Hybrid", "Hybrid + rerank")
TARGET = "Hybrid + rerank"


def compare(corpus, questions, profiles, device):
    for name, budgets in profiles.items():
        length = token_counter(native_tokenizer(name), ENCODERS[name][2])
        for budget in budgets:
            docs = [c for c in split_records(corpus, budget, length) if c.section == "overview"]
            locks = {(budget, "none" if method == "BM25" else name, method, DEPTH) for method in METHODS}
            print("Profile", name, budget, len(docs), "overviews", flush=True)
            for row in evaluate(questions, docs, budget, device, locks):
                # For BM25, encoder identifies only the tokenizer used to split the documents.
                yield {**row, "encoder": name, "chunks": len(docs)}


def summarize(rows):
    df = pd.DataFrame(rows)
    keys = ["encoder", "tokens", "method"]
    if df.duplicated(keys + ["id"]).any():
        raise ValueError("Duplicate predictions")
    expected = set(df.id)
    if any(set(group.id) != expected for _, group in df.groupby(keys)):
        raise ValueError("Methods were scored on different inputs")
    scores = df.groupby(keys + ["lang"])[METRICS].mean().reset_index()
    if not scores.groupby(keys).size().eq(2).all():
        raise ValueError("Both languages are required")
    report = scores.groupby(keys)[METRICS].mean().reset_index()
    return report, scores


def lock(dev):
    if {r["split"] for r in dev} != {"dev"}:
        raise ValueError("Select only on Dev")
    report, _ = summarize(dev)
    ranking = report[report.method == TARGET].sort_values(
        ["hit1", "mrr5", "recall5", "tokens", "encoder"], ascending=[False, False, False, True, True])
    return ranking.drop_duplicates("encoder")


def run(output, device):
    root = snapshot()
    corpus = records(root)
    cases = freeze(topics(root, corpus), output, "topics")
    dev = list(compare(corpus, [q for q in cases if q["split"] == "dev"], BUDGETS, device))
    locked = lock(dev)
    if set(locked.encoder) != set(BUDGETS):
        raise ValueError("Incomplete encoder comparison")
    locked.to_json(output / "locked.json", orient="records", indent=2)
    print("Locked", locked.to_string(index=False), flush=True)
    profiles = {r.encoder: (r.tokens,) for r in locked.itertuples()}
    test = list(compare(corpus, [q for q in cases if q["split"] == "test"], profiles, device))
    for split, rows in (("dev", dev), ("test", test)):
        save(output / f"{split}-ranks.jsonl", rows)
        table, by_language = summarize(rows)
        table.to_json(output / f"{split}.json", orient="records", indent=2)
        by_language.to_json(output / f"{split}-language.json", orient="records", indent=2)
        print("Results", split, table.round(4).to_string(index=False), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--device", default="cuda")
    args = parser.parse_args()
    run(args.output, args.device)

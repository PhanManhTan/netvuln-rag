"""Measure source coverage with the native tokenizer and document prefix of each encoder."""
import argparse
from collections import Counter
from functools import lru_cache
from pathlib import Path

import pandas as pd
from transformers import AutoTokenizer

from config.settings import ChunkOptions
from data_pipeline.chunker import create_chunks
from evaluation.bilingual import records, save, snapshot
from evaluation.retrieval_ranking_comparison import ENCODERS

BUDGETS = {"MiniLM": (128,), "E5-base": (128, 256, 384, 512), "BGE-M3": (128, 256, 384, 512)}


def native_tokenizer(name):
    repo, revision, _, _ = ENCODERS[name]
    return AutoTokenizer.from_pretrained(repo, revision=revision)


def token_counter(tokenizer, prefix):
    @lru_cache(maxsize=20000)
    def length(text):
        return len(tokenizer.encode(prefix + text, add_special_tokens=True, truncation=False, verbose=False))
    return length


def split_records(corpus, limit, length):
    options = ChunkOptions(max_tokens=limit)
    for key in sorted(corpus):
        record = corpus[key]
        chunks = create_chunks(record, options=options, count_tokens=length)
        original = create_chunks(record, options=ChunkOptions())
        if not chunks or any(length(c.text) > limit for c in chunks):
            raise ValueError(f"Missing or oversized chunk for {key}")
        # A split overview repeats its identity on every part. Remove only that header.
        header = f"{record.vulnerability_id} — {record.display_name}.\n"
        for item in original:
            if item.section != "overview":
                continue
            parts = [c for c in chunks if c.section == "overview" and c.source_id == item.source_id]
            if any(not p.text.startswith(header) for p in parts):
                raise ValueError(f"Missing overview header for {key}")
            if header + "".join(p.text[len(header):] for p in parts) != item.text:
                raise ValueError(f"Overview changed for {key}")
        if {(c.section, c.source_id, c.source_url) for c in original} != {
                (c.section, c.source_id, c.source_url) for c in chunks}:
            raise ValueError(f"Source coverage changed for {key}")
        yield from chunks


def audit(output):
    corpus = records(snapshot())
    report, examples = [], []
    baseline = [c for r in corpus.values() for c in create_chunks(r, options=ChunkOptions())]
    sample = max((c for c in baseline if c.section == "overview"), key=lambda c: len(c.text))
    for name, budgets in BUDGETS.items():
        length = token_counter(native_tokenizer(name), ENCODERS[name][2])
        for limit in budgets:
            chunks = list(split_records(corpus, limit, length))
            counts = Counter(c.section for c in chunks)
            lengths = [length(c.text) for c in chunks]
            report.append(dict(encoder=name, budget=limit, records=len(corpus), original=len(baseline),
                               oversized_before=sum(length(c.text) > limit for c in baseline),
                               overview=counts["overview"], rules=counts["applicability"],
                               fixes=counts["remediation"], chunks=len(chunks), max_tokens=max(lengths),
                               oversized_after=sum(n > limit for n in lengths), total_tokens=sum(lengths)))
            print("Profile", report[-1], flush=True)
            for c in chunks:
                if c.record_id == sample.record_id and c.section == "overview":
                    examples.append(dict(encoder=name, budget=limit, document=c.record_id,
                                         tokens=length(c.text), text=c.text, source=c.source_url))
    save(output / "sample.jsonl", examples)
    save(output / "original.jsonl", [dict(document=sample.record_id, text=sample.text, source=sample.source_url)])
    pd.DataFrame(report).to_json(output / "chunks.json", orient="records", indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    audit(parser.parse_args().output)

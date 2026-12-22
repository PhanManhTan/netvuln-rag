"""Replay the archived RouterOS product crawl against independent NVD release queries."""
import argparse
from pathlib import Path

import pandas as pd

from config.settings import Settings
from data_pipeline.nvd import NVDAdapter
from data_pipeline.versioning import MatchStatus
from evaluation.bilingual import records, release_labels, save, snapshot
from rag.retrieval.retriever import Retriever


def run(output):
    root = snapshot(releases=True)
    before = {key: value for key, value in records(root).items() if key[0] == "routeros"}
    engine = Retriever(Settings(), rank_structured=False)
    adapter = NVDAdapter(engine.settings, engine.catalog.by_id("routeros"))
    raw, = (root / "catalog-v1/raw/routeros/nvd").glob("*/manifest.json")
    current = adapter._normalize_product_query(raw.parent)
    after = {("routeros", cid): r for cid, r in current.items()}
    if before.keys() != after.keys():
        raise ValueError("A source record was lost or added during reprocessing")
    results, details = [], []
    for product, release, origin, labels in release_labels(root):
        if product != "routeros":
            continue
        expected = set(labels)
        query = engine.parse(f"Which published CVEs affect RouterOS {release}?")
        for stage, corpus in (("Archived", before), ("Reprocessed", after)):
            engine._records = corpus
            decisions = engine._structured_decisions(query)
            confirmed = {d.vulnerability_id for d in decisions if d.status == MatchStatus.AFFECTED}
            review = engine._conditional_candidates(query, decisions)
            pending = {item.vulnerability_id for item in review}
            if pending & confirmed:
                raise ValueError("A conditional candidate was counted as confirmed")
            results.append(dict(release=release, stage=stage, expected=len(expected),
                                confirmed=len(confirmed & expected), review=len(pending & expected),
                                missing=len(expected - confirmed - pending),
                                extra_confirmed=len(confirmed - expected), extra_review=len(pending - expected)))
            for item in review:
                details.append(dict(release=release, cve=item.vulnerability_id,
                                    in_reference=item.vulnerability_id in expected,
                                    conditions=item.payload["conditions"], source=item.source_url))
    output.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(results).to_json(output / "audit.json", orient="records", indent=2)
    save(output / "review.jsonl", details)
    print("Source records", len(before), "Query pairs", len(results) // 2, flush=True)
    print(pd.DataFrame(results).to_string(index=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args().output)

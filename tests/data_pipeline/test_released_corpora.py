"""Check source coverage and citation bindings in the restored Hugging Face snapshots."""

import hashlib
import json
from pathlib import Path

import pytest

DATA = Path(__file__).resolve().parents[2] / "data"


def read_rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


@pytest.mark.parametrize(("dataset", "records", "chunks"), [("nt539", 322, 2518), ("legacy", 36, 195)])
def test_corpus_matches_raw_pages_and_manifest(dataset, records, chunks):
    root = DATA / "nt539/corpus" / dataset / "processed"
    manifest = json.loads((root / "manifest.json").read_bytes())
    assert (manifest["record_count"], manifest["chunk_count"]) == (records, chunks)
    assert sum(p["record_count"] for p in manifest["products"]) == records
    assert sum(p["chunk_count"] for p in manifest["products"]) == chunks

    for product in manifest["products"]:
        key = product["product_id"]
        run = product["input_runs"]["nvd"]
        if dataset == "nt539":
            raw = DATA / "reference/nvd/product-kb" / run / key / "cves"
        else:
            raw = DATA / "raw" / key / "nvd" / run
        ids = {
            item["cve"]["id"]
            for page in raw.glob("page_*.json")
            for item in json.loads(page.read_bytes())["vulnerabilities"]
        }
        if dataset == "nt539":
            ids.update(item["id"] for item in read_rows(raw.parent / "unindexed.jsonl"))

        for kind in ("structured", "chunks"):
            path = root / product[f"{kind}_path"]
            assert hashlib.sha256(path.read_bytes()).hexdigest() == product[f"{kind}_sha256"]

        by_record = {r["record_id"]: r for r in read_rows(root / product["structured_path"])}
        assert len(by_record) == product["record_count"]
        assert {r["vulnerability_id"] for r in by_record.values()} == ids
        evidence = read_rows(root / product["chunks_path"])
        assert len(evidence) == len({row["chunk_id"] for row in evidence}) == product["chunk_count"]
        for row in evidence:
            record = by_record[row["record_id"]]
            assert row["vulnerability_id"] == record["vulnerability_id"]
            assert row["product_id"] == record["product_id"] == key
            assert row["text"].strip()
            assert any(
                source["source_id"] == row["source_id"] and source["url"] == row["source_url"]
                for source in record["sources"]
            )

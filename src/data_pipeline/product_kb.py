"""Compile a frozen product crawl into standard RAG records and chunks."""

import json
from pathlib import Path

from config.products import get_product_catalog
from config.settings import Settings
from data_pipeline.nvd import NVDAdapter
from data_pipeline.process import _add_chunks, _load_records, _publish_snapshot, _sha256, _write_jsonl


def process_product_snapshot(snapshot: Path, settings: Settings) -> list[dict]:
    manifest = json.loads((snapshot / "manifest.json").read_bytes())
    if manifest.get("scope") != "product_only":
        raise ValueError("KB must come from a product-only NVD snapshot")
    hashes = manifest["sha256"]
    for name, digest in hashes.items():
        path = snapshot / name
        if not path.resolve().is_relative_to(snapshot.resolve()) or _sha256(path) != digest:
            raise ValueError(f"Frozen product snapshot changed: {name}")

    def build(staged: Settings) -> list[dict]:
        products = []
        # Replay only products whose files are pinned in this historical snapshot.
        catalog = get_product_catalog(staged.product_config_file)
        pinned = {name.split("/")[0] for name in hashes if name.endswith("/cves/manifest.json")}
        if not pinned or pinned - {profile.product_id for profile in catalog.products}:
            raise ValueError("Expected a pinned product-only crawl for known products")
        for profile in catalog.products:
            product = profile.product_id
            if product not in pinned:
                continue
            profile = profile.model_copy(update={"versions": ()})
            raw = snapshot / product / "cves"
            relative = f"{product}/cves"
            crawl = json.loads((raw / "manifest.json").read_bytes())
            queries = crawl.get("cpe_queries", [{**crawl, "cpe": crawl.get("target_cpe")}])
            pages = {page.name for page in raw.glob("page_*.json")}
            if (
                crawl.get("product_id") != product or crawl.get("status") != "completed"
                or "version_queries" in crawl or crawl.get("requested_limit") is not None
                or {query["cpe"] for query in queries} != {profile.cpe, *profile.cpe_aliases}
                or any(query.get("version") is not None or query.get("stopped_early")
                       or query["downloaded"] != query["total_results"] for query in queries)
                or pages != set(crawl["pages"]) or any(f"{relative}/{name}" not in hashes for name in pages)
            ):
                raise ValueError(f"Incomplete or version-specific KB crawl for {product}")

            adapter = NVDAdapter(staged, profile)
            path = staged.structured_file(product)
            adapter.process(raw, path)
            records = {cve: record for cve, record in _load_records(path).items() if record.status != "Rejected"}
            name = f"{product}/unindexed.jsonl"
            if name in hashes:
                supplement = snapshot / name
                with supplement.open(encoding="utf-8") as file:
                    for line in file:
                        raw_record = json.loads(line)
                        if raw_record.get("configurations") or raw_record.get("vulnStatus") == "Rejected":
                            raise ValueError(f"Unexpected CVE in missing-CPE supplement for {product}")
                        record = adapter._normalize(raw_record, supplement, retrieved_at=manifest["retrieved_at"])
                        records.setdefault(record.vulnerability_id, record)
            _write_jsonl(path, (records[cve] for cve in sorted(records)))
            row = {
                "product_id": product,
                "input_runs": {"nvd": snapshot.name},
                "query_versions": [],
                "record_count": len(records),
                "structured_path": path.relative_to(staged.processed_data_dir).as_posix(),
                "structured_sha256": _sha256(path),
            }
            products.append(_add_chunks(staged, row, records.values()))
        return products

    return _publish_snapshot(settings, build, settings.processed_manifest)

"""Build validated structured records and source-attributed chunks."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Callable, Iterable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from shutil import copyfile, rmtree
from typing import Any
from uuid import uuid4

from config.products import ProductProfile, add_product_arguments, get_product_catalog, select_products
from config.settings import MANIFEST_FILENAME, ChunkOptions, Settings, add_storage_arguments, get_settings
from data_pipeline.chunker import create_chunks
from data_pipeline.nvd import get_source_adapter, is_partial_crawl, write_json_file
from data_pipeline.schemas import (
    CuratedRouterOSAdvisory,
    SourceReference,
    TextChunk,
    VersionRule,
    VulnerabilityRecord,
)
from data_pipeline.versioning import detect_conflicts


def iter_snapshot_chunks(paths: Iterable[Path]) -> Iterator[TextChunk]:
    for path in paths:
        with path.open("r", encoding="utf-8") as file:
            for line in file:
                if line.strip():
                    yield TextChunk.model_validate_json(line)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_processed_manifest(settings: Settings, path: Path | None = None) -> dict[str, Any]:
    """Read a processed snapshot and translate paths from older machines."""
    manifest = json.loads((path or settings.processed_manifest).read_text(encoding="utf-8"))
    for item in manifest["products"]:
        product_id = item["product_id"]
        for key, artifact in (
            ("structured_path", settings.structured_file(product_id)),
            ("chunks_path", settings.chunks_file(product_id)),
        ):
            saved = item.get(key)
            if saved and (PureWindowsPath(saved).is_absolute() or PurePosixPath(saved).is_absolute()):
                item[key] = artifact.relative_to(settings.processed_data_dir).as_posix()
    return manifest


def resolve_processed_artifact(settings: Settings, item: dict[str, Any], kind: str) -> Path:
    """Validate an artifact from a product entry in a captured manifest."""
    root = settings.processed_data_dir.resolve()
    path = (root / item[f"{kind}_path"]).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"Processed artifact path escapes its data directory: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"Processed artifact is missing: {path}")
    digest = item.get(f"{kind}_sha256")
    if digest and _sha256(path) != digest:
        raise ValueError(f"Processed artifact hash differs from the manifest: {path}")
    return path


def processed_snapshot_paths(settings: Settings, *, product_id: str | None = None) -> dict[str, list[Path]]:
    """Resolve both artifact types against one published manifest."""
    catalog = get_product_catalog(settings.product_config_file)
    product_ids = tuple(
        profile.product_id for profile in catalog.products if product_id in (None, profile.product_id)
    )
    paths: dict[str, list[Path]] = {"structured": [], "chunks": []}
    try:
        manifest = load_processed_manifest(settings)
    except FileNotFoundError:
        # Older deployments can supply the original fixed files without a manifest.
        for selected_id in product_ids:
            for kind, path in (
                ("structured", settings.structured_file(selected_id)),
                ("chunks", settings.chunks_file(selected_id)),
            ):
                if path.is_file():
                    paths[kind].append(path)
        return paths

    for item in manifest["products"]:
        if item["product_id"] not in product_ids:
            continue
        for kind, files in paths.items():
            files.append(resolve_processed_artifact(settings, item, kind))
    return paths


def select_run(source_dir: Path, run: str) -> Path:
    """Resolve an explicit run ID or the newest successfully completed run."""

    if run != "latest":
        selected = source_dir / run
        if selected.resolve().parent != source_dir.resolve():
            raise ValueError(f"Run ID must name a direct child of {source_dir}: {run}")
        if not selected.is_dir():
            raise FileNotFoundError(f"Run không tồn tại: {selected}")
        manifest = json.loads((selected / MANIFEST_FILENAME).read_text(encoding="utf-8"))
        if is_partial_crawl(manifest):
            raise ValueError(f"Incomplete NVD crawl: {selected}. Repeat the crawl without --limit.")
        if manifest.get("status") != "completed":
            raise ValueError(f"Run chưa crawl thành công: {selected}")
        return selected
    candidates: list[Path] = []
    for directory in source_dir.iterdir() if source_dir.exists() else ():
        manifest_path = directory / MANIFEST_FILENAME
        if not directory.is_dir() or not manifest_path.exists():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if manifest.get("status") == "completed" and not is_partial_crawl(manifest):
            candidates.append(directory)
    if not candidates:
        raise FileNotFoundError(f"Không có completed run trong {source_dir}")
    return max(candidates, key=lambda path: path.name)


def select_related_vendor_run(source_dir: Path, nvd_run_id: str) -> Path:
    """Select only a vendor run explicitly derived from the chosen NVD run."""

    candidates: list[Path] = []
    for directory in source_dir.iterdir() if source_dir.exists() else ():
        manifest_path = directory / MANIFEST_FILENAME
        if not manifest_path.exists():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if manifest.get("status") == "completed" and manifest.get("input_nvd_run") == nvd_run_id:
            candidates.append(directory)
    if not candidates:
        raise FileNotFoundError(f"Không có vendor run ứng với NVD run {nvd_run_id} trong {source_dir}")
    return max(candidates, key=lambda path: path.name)


def _load_records(path: Path) -> dict[str, VulnerabilityRecord]:
    records: dict[str, VulnerabilityRecord] = {}
    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, 1):
            if not line.strip():
                continue
            try:
                record = VulnerabilityRecord.model_validate_json(line)
            except Exception as exc:
                raise ValueError(f"Structured row lỗi tại {path}:{line_number}: {exc}") from exc
            records[record.vulnerability_id] = record
    return records


def _load_routeros_curated(path: Path) -> tuple[list[CuratedRouterOSAdvisory], dict[str, int | bool]]:
    rows: list[CuratedRouterOSAdvisory] = []
    counts: dict[str, int | bool] = {
        "total": 0,
        "approved": 0,
        "draft": 0,
        "rejected": 0,
        "approved_with_rules": 0,
        "milestone_met": False,
    }
    if not path.exists():
        return rows, counts
    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, 1):
            if not line.strip():
                continue
            try:
                row = CuratedRouterOSAdvisory.model_validate_json(line)
            except Exception as exc:
                raise ValueError(f"Curated row lỗi tại {path}:{line_number}: {exc}") from exc
            rows.append(row)
            counts["total"] += 1
            counts[row.review_status] += 1
    duplicates = [
        cve
        for cve in {row.vulnerability_id for row in rows}
        if sum(item.vulnerability_id == cve for item in rows) > 1
    ]
    if duplicates:
        raise ValueError(f"Curated RouterOS phải có đúng một row mỗi CVE, bị trùng: {sorted(duplicates)}")
    counts["approved_with_rules"] = sum(
        row.review_status == "approved" and bool(row.version_rules) for row in rows
    )
    counts["milestone_met"] = int(counts["approved"]) >= 15 and int(counts["approved_with_rules"]) >= 10
    return rows, counts


def _merge_routeros_curated(
    records: dict[str, VulnerabilityRecord],
    curated_path: Path,
    settings: Settings,
) -> dict[str, int | bool]:
    rows, counts = _load_routeros_curated(curated_path)
    for row in rows:
        if row.review_status != "approved" or row.vulnerability_id not in records:
            continue
        record = records[row.vulnerability_id]
        source = SourceReference(
            source_id=row.advisory_id,
            authority="vendor",
            source_type=row.source_type,
            url=row.source_url,
            title=row.title,
            published=row.published,
            updated=row.updated,
            retrieved_at=row.retrieved_at,
            raw_path=settings.source_file_reference(curated_path),
        )
        sources = tuple(dict.fromkeys((*record.sources, source)))
        rules = (*record.applicability, *row.version_rules)
        conflicts = detect_conflicts(rules)
        records[row.vulnerability_id] = VulnerabilityRecord.model_validate(
            {
                **record.model_dump(mode="python"),
                "sources": sources,
                "applicability": rules,
                # Resolution happens per queried interval; both authorities must remain available.
                "effective_rules": rules,
                "has_source_conflict": bool(conflicts),
                "conflict_intervals": conflicts,
            }
        )
    return counts


def _load_normalized_vendor_rows(
    path: Path,
) -> dict[str, list[tuple[SourceReference, tuple[VersionRule, ...]]]]:
    """Load FortiGuard normalized rows emitted beside immutable raw pages."""

    output: dict[str, list[tuple[SourceReference, tuple[VersionRule, ...]]]] = {}
    if not path.exists():
        return output
    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, 1):
            if not line.strip():
                continue
            try:
                item: dict[str, Any] = json.loads(line)
                cve = str(item["vulnerability_id"]).upper()
                source = SourceReference.model_validate(item["source"])
                rules = tuple(VersionRule.model_validate(rule) for rule in item["version_rules"])
            except Exception as exc:
                raise ValueError(f"Vendor row lỗi tại {path}:{line_number}: {exc}") from exc
            output.setdefault(cve, []).append((source, rules))
    return output


def _merge_fortiguard(records: dict[str, VulnerabilityRecord], run_dir: Path | None) -> int:
    if run_dir is None:
        return 0
    rows = _load_normalized_vendor_rows(run_dir / "advisories.jsonl")
    merged = 0
    for cve, assertions in rows.items():
        if cve not in records:
            continue
        record = records[cve]
        vendor_sources = tuple(source for source, _ in assertions)
        vendor_rules = tuple(rule for _, rules in assertions for rule in rules)
        rules = (*record.applicability, *vendor_rules)
        conflicts = detect_conflicts(rules)
        records[cve] = VulnerabilityRecord.model_validate(
            {
                **record.model_dump(mode="python"),
                "sources": tuple(dict.fromkeys((*record.sources, *vendor_sources))),
                "applicability": rules,
                "effective_rules": rules,
                "has_source_conflict": bool(conflicts),
                "conflict_intervals": conflicts,
            }
        )
        merged += 1
    return merged


def _compact_row(row: VulnerabilityRecord | TextChunk) -> dict[str, Any]:
    data = row.model_dump(mode="json", exclude_defaults=True)
    data["schema_version"] = row.schema_version
    return data


def _write_jsonl(path: Path, rows: Iterable[VulnerabilityRecord | TextChunk]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as file:
        for row in rows:
            file.write(json.dumps(_compact_row(row), ensure_ascii=False, sort_keys=True) + "\n")


def _write_chunks(path: Path, records: Iterable[VulnerabilityRecord], settings: Settings) -> int:
    options = settings.resolve_chunking()
    counter = None
    if options.max_tokens:
        from transformers import AutoTokenizer

        settings.require_embedding()
        tokenizer = AutoTokenizer.from_pretrained(
            settings.embedding_model, cache_dir=settings.embedding_cache_dir
        )

        def counter(text: str) -> int:
            return len(
                tokenizer.encode(settings.embedding_document_prefix + text, truncation=False, verbose=False)
            )

    chunks = [
        chunk for record in records for chunk in create_chunks(record, options=options, count_tokens=counter)
    ]
    # Stable sort preserves the section and window order emitted by create_chunks.
    chunks.sort(key=lambda chunk: chunk.record_id)
    _write_jsonl(path, chunks)
    return len(chunks)


def _normalize_product(
    profile: ProductProfile,
    run: str,
    selected: Settings,
) -> tuple[dict[str, Any], dict[str, VulnerabilityRecord]]:
    source_run = select_run(selected.raw_product_source_dir(profile.product_id), run)
    structured_path = selected.structured_file(profile.product_id)
    get_source_adapter(selected, profile).process(source_run, structured_path)
    records = _load_records(structured_path)

    curated_counts: dict[str, int | bool] | None = None
    vendor_run: Path | None = None
    vendor_merged = 0
    if profile.vendor_source == "mikrotik_curated":
        curated_path = selected.curated_data_dir / profile.product_id / "vendor_advisories.jsonl"
        curated_counts = _merge_routeros_curated(records, curated_path, selected)
    elif profile.vendor_source:
        source_dir = selected.raw_product_source_dir(profile.product_id, profile.vendor_source)
        try:
            vendor_run = select_related_vendor_run(source_dir, source_run.name)
        except FileNotFoundError:
            vendor_run = None
        vendor_merged = _merge_fortiguard(records, vendor_run)

    _write_jsonl(structured_path, (records[cve] for cve in sorted(records)))
    input_runs = {selected.data_source: source_run.name}
    if profile.vendor_source and vendor_run:
        input_runs[profile.vendor_source] = vendor_run.name
    return {
        "product_id": profile.product_id,
        "input_runs": input_runs,
        "query_versions": [target.version for target in profile.versions],
        "record_count": len(records),
        "structured_path": structured_path.relative_to(selected.processed_data_dir).as_posix(),
        "structured_sha256": _sha256(structured_path),
        "curated": curated_counts,
        "vendor_records_merged": vendor_merged,
    }, records


def _add_chunks(
    settings: Settings,
    product: dict[str, Any],
    records: Iterable[VulnerabilityRecord],
) -> dict[str, Any]:
    path = settings.chunks_file(product["product_id"])
    count = _write_chunks(path, records, settings)
    return {
        **product,
        "chunk_count": count,
        "chunks_path": path.relative_to(settings.processed_data_dir).as_posix(),
        "chunks_sha256": _sha256(path),
    }


def process_product(
    profile: ProductProfile,
    run: str = "latest",
    settings: Settings | None = None,
) -> dict[str, Any]:
    selected = settings or get_settings()
    product, records = _normalize_product(profile, run, selected)
    return _add_chunks(selected, product, records.values())


def _publish_snapshot(
    settings: Settings,
    build: Callable[[Settings], list[dict[str, Any]]],
    manifest_path: Path,
) -> list[dict[str, Any]]:
    """Stage all product artifacts before publishing the manifest that names them."""
    chunking = settings.resolve_chunking() if manifest_path != settings.normalized_manifest else None
    snapshot = settings.processed_data_dir / "snapshots" / uuid4().hex
    snapshot.mkdir(parents=True)
    try:
        results = build(replace(settings, processed_data_dir=snapshot, chunking=chunking))
    except BaseException:
        rmtree(snapshot, ignore_errors=True)
        raise

    prefix = snapshot.relative_to(settings.processed_data_dir)
    for item in results:
        for key in ("structured_path", "chunks_path"):
            if key in item:
                item[key] = (prefix / item[key]).as_posix()
    manifest = {
        "schema_version": "1.0",
        "built_at": datetime.now(UTC).isoformat(),
        "products": results,
        "record_count": sum(item["record_count"] for item in results),
        "chunk_count": sum(item.get("chunk_count", 0) for item in results),
    }
    if chunking is not None:
        manifest["chunking"] = chunking.to_manifest()
        if chunking.max_tokens:
            manifest["chunking"].update(
                tokenizer=settings.embedding_model, document_prefix=settings.embedding_document_prefix
            )
    temporary_manifest = settings.processed_data_dir / f".manifest-{snapshot.name}.tmp"
    try:
        with temporary_manifest.open("x", encoding="utf-8") as file:
            json.dump(manifest, file, ensure_ascii=False, indent=2)
        temporary_manifest.replace(manifest_path)
    finally:
        temporary_manifest.unlink(missing_ok=True)
    return results


def process_data(
    product_ids: Iterable[str | ProductProfile] | None = None,
    run: str = "latest",
    settings: Settings | None = None,
    *,
    nvd_runs: dict[str, str] | None = None,
    normalize_only: bool = False,
) -> list[dict[str, Any]]:
    selected = settings or get_settings()
    catalog = get_product_catalog(selected.product_config_file)
    profiles = catalog.products if product_ids is None else tuple(
        catalog.by_id(item) if isinstance(item, str) else item for item in product_ids
    )
    runs = nvd_runs or {}

    def build(staged: Settings) -> list[dict[str, Any]]:
        if normalize_only:
            return [
                _normalize_product(profile, runs.get(profile.product_id, run), staged)[0]
                for profile in profiles
            ]
        return [process_product(profile, runs.get(profile.product_id, run), staged) for profile in profiles]

    manifest = selected.normalized_manifest if normalize_only else selected.processed_manifest
    return _publish_snapshot(selected, build, manifest)


def rechunk_data(settings: Settings, *, from_normalized: bool = False) -> list[dict[str, Any]]:
    """Regenerate chunks from the published structured files and preserve raw-run provenance."""
    manifest = settings.normalized_manifest if from_normalized else settings.processed_manifest
    products = load_processed_manifest(settings, manifest)["products"]
    if not products:
        raise ValueError("Processed manifest has no products. Run data_pipeline.process first.")
    catalog = get_product_catalog(settings.product_config_file)

    def build(staged: Settings) -> list[dict[str, Any]]:
        results = []
        for product in products:
            product_id = catalog.by_id(product["product_id"]).product_id
            source = resolve_processed_artifact(settings, product, "structured")
            structured = staged.structured_file(product_id)
            structured.parent.mkdir(parents=True, exist_ok=True)
            copyfile(source, structured)
            records = _load_records(structured)
            row = {
                **product,
                "product_id": product_id,
                "record_count": len(records),
                "structured_path": structured.relative_to(staged.processed_data_dir).as_posix(),
                "structured_sha256": _sha256(structured),
            }
            results.append(_add_chunks(staged, row, records.values()))
        return results

    return _publish_snapshot(settings, build, settings.processed_manifest)


def add_chunk_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--chunk-sections", help="Comma-separated sections from overview, applicability, and remediation"
    )
    limits = parser.add_mutually_exclusive_group()
    limits.add_argument("--chunk-max-tokens", type=int, help="Maximum tokenizer length including special tokens")
    limits.add_argument(
        "--chunk-max-chars", type=int, help="Maximum characters per chunk (0 keeps each section whole)"
    )
    parser.add_argument(
        "--chunk-overlap-chars", type=int, help="Characters shared by consecutive chunks within a section"
    )


def _has_chunk_options(args: argparse.Namespace) -> bool:
    values = (args.chunk_sections, args.chunk_max_chars, args.chunk_max_tokens, args.chunk_overlap_chars)
    return any(value is not None for value in values)


def apply_chunk_arguments(
    parser: argparse.ArgumentParser, args: argparse.Namespace, settings: Settings
) -> Settings:
    try:
        if not _has_chunk_options(args):
            chunking = settings.resolve_chunking()
        else:
            chunking = ChunkOptions.from_env(
                sections=args.chunk_sections,
                max_chars=args.chunk_max_chars,
                max_tokens=args.chunk_max_tokens,
                overlap_chars=args.chunk_overlap_chars,
            )
        return replace(settings, chunking=chunking)
    except ValueError as exc:
        parser.error(str(exc))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build structured records and chunks")
    add_product_arguments(parser)
    parser.add_argument("--run", help="Raw run ID (default: latest)")
    parser.add_argument(
        "--product-snapshot", type=Path, help="Build from an independent frozen NVD product snapshot"
    )
    parser.add_argument("--file", "-file", type=Path, help="Normalize a single raw NVD JSON file")
    parser.add_argument(
        "--output", type=Path, help="Write the normalized records to this JSON file with --file"
    )
    stages = parser.add_mutually_exclusive_group()
    stages.add_argument(
        "--normalize-only", action="store_true", help="Write structured records and the normalized manifest"
    )
    stages.add_argument(
        "--chunks-only", action="store_true", help="Create chunks from the normalized manifest"
    )
    stages.add_argument(
        "--rechunk", action="store_true", help="Rebuild chunks for the current processed snapshot"
    )
    add_chunk_arguments(parser)
    add_storage_arguments(parser)
    return parser


def _validate_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Check stage and input combinations before writing any files."""
    chunking_only = args.chunks_only or args.rechunk
    has_chunk_options = _has_chunk_options(args)
    if (args.file is None) != (args.output is None):
        parser.error("--file and --output must be used together")
    if args.file is not None and (
        args.productlist or args.all_products or len(args.product or []) > 1
        or args.run is not None or args.product_snapshot or chunking_only
    ):
        parser.error("--file normalizes one NVD file for one product")
    if chunking_only and (args.product or args.all_products or args.run is not None):
        parser.error("--chunks-only and --rechunk use the input manifest's product scope")
    if args.product_snapshot and (
        args.product or args.all_products or args.run is not None or chunking_only or args.normalize_only
    ):
        parser.error("--product-snapshot uses the products in the snapshot and builds both records and chunks")
    if (args.file is not None or args.normalize_only) and has_chunk_options:
        parser.error("Chunk arguments apply to stages that build chunks")


def _normalize_file(args: argparse.Namespace, settings: Settings, profile: ProductProfile) -> None:
    if args.file.resolve() == args.output.resolve():
        raise ValueError("--output must be different from the raw input file")
    records = get_source_adapter(settings, profile).normalize_file(args.file)
    write_json_file(args.output, [_compact_row(record) for record in records])
    print(f"{profile.product_id}: {len(records)} records saved to {args.output}")


def _run_stage(
    parser: argparse.ArgumentParser, args: argparse.Namespace, settings: Settings
) -> list[dict[str, Any]]:
    if args.productlist and (args.product_snapshot or args.chunks_only or args.rechunk):
        settings = replace(settings, product_config_file=args.productlist.resolve())
    if args.product_snapshot:
        from data_pipeline.product_kb import process_product_snapshot

        return process_product_snapshot(args.product_snapshot, settings)
    if args.chunks_only or args.rechunk:
        return rechunk_data(settings, from_normalized=args.chunks_only)
    settings, profiles = select_products(parser, args, settings)
    run = args.run if args.run is not None else "latest"
    return process_data(profiles, run, settings, normalize_only=args.normalize_only)


def format_product_summary(result: dict[str, Any]) -> str:
    """Report the crawl scope separately from any later release matching."""
    versions = result.get("query_versions")
    scope = "scope unavailable" if versions is None else ", ".join(versions) or "no version filter"
    chunks = f", {result['chunk_count']} chunks" if "chunk_count" in result else ""
    return f"{result['product_id']} [{scope}]: {result['record_count']} records{chunks}"


def main() -> int:
    settings = get_settings()
    parser = _build_parser()
    args = parser.parse_args()
    settings = settings.with_storage(data_dir=args.data_dir)
    _validate_args(parser, args)
    try:
        if args.file is not None:
            settings, (profile,) = select_products(parser, args, settings)
            _normalize_file(args, settings, profile)
            return 0
        if not args.normalize_only:
            settings = apply_chunk_arguments(parser, args, settings)
        results = _run_stage(parser, args, settings)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    for result in results:
        print(format_product_summary(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

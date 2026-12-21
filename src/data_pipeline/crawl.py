"""Generic command for collecting raw data through the configured adapter."""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path

from requests import RequestException

from config.products import ProductProfile, add_product_arguments, select_products
from config.settings import Settings, add_storage_arguments, get_settings
from data_pipeline.fortiguard import FortiGuardAdapter
from data_pipeline.nvd import CrawlOptions, NVDAdapter, get_source_adapter


def crawl_data(
    profile: ProductProfile,
    output_dir: Path | None = None,
    limit: int | None = None,
    settings: Settings | None = None,
) -> Path:
    selected = settings or get_settings()
    options = CrawlOptions(output_dir=output_dir, limit=limit)
    return get_source_adapter(selected, profile).crawl(options)


def crawl_product(
    profile: ProductProfile,
    output_dir: Path | None = None,
    limit: int | None = None,
    settings: Settings | None = None,
) -> dict[str, Path]:
    """Collect every configured source for one product."""

    selected = settings or get_settings()
    nvd_run = crawl_data(profile, output_dir, limit, selected)
    runs = {selected.data_source: nvd_run}
    if profile.vendor_source == "fortiguard":
        runs["fortiguard"] = FortiGuardAdapter(selected, profile).crawl(
            nvd_run, CrawlOptions(limit=limit)
        )
    return runs


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("phải là số nguyên lớn hơn 0")
    return parsed


def main() -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Collect raw vulnerability data")
    add_storage_arguments(parser)
    parser.add_argument(
        "--output", type=Path,
        help="Raw data root for a catalog, one run directory for --product, or a JSON file for --cve",
    )
    products = add_product_arguments(parser)
    products.add_argument("--cve", help="Download one CVE by ID into the --output JSON file")
    parser.add_argument(
        "--limit",
        type=_positive_int,
        help="Maximum records per NVD query (per configured version, otherwise per product)",
    )
    args = parser.parse_args()
    settings = settings.with_storage(data_dir=args.data_dir)
    if args.cve is not None:
        if args.output is None or args.limit is not None:
            parser.error("--cve requires --output and handles exactly one record")
        try:
            NVDAdapter.crawl_cve(settings, args.cve, args.output)
        except (RequestException, OSError, ValueError) as exc:
            parser.error(str(exc))
        print(f"Raw NVD response saved to {args.output}")
        return 0
    settings, selected = select_products(parser, args, settings)
    run_dir = args.output
    if args.output and (args.productlist or args.all_products):
        # Keep the usual <product>/<source>/<run-id> layout under the requested root.
        settings = replace(settings, raw_data_dir=args.output.resolve())
        run_dir = None
    for profile in selected:
        runs = crawl_product(profile, run_dir, args.limit, settings)
        for source, output in runs.items():
            print(f"{profile.product_id}/{source}: raw data saved to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

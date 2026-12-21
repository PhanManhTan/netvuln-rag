"""Validated product profiles used across ingestion and retrieval."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from config.settings import DEFAULT_PRODUCT_CONFIG, Settings


class VersionTarget(BaseModel):
    model_config = ConfigDict(frozen=True)

    version: str = Field(pattern=r"^[0-9]+(?:\.[0-9A-Za-z-]+)+$")
    cpe: str


class ProductProfile(BaseModel):
    """Stable identity and source configuration for a supported product."""

    model_config = ConfigDict(frozen=True)

    product_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$")
    vendor: str
    product: str
    display_name: str
    aliases: tuple[str, ...] = ()
    cpe: str
    cpe_aliases: tuple[str, ...] = ()
    version_strategy: Literal["numeric_branch_intervals"] = "numeric_branch_intervals"
    version_scheme: Literal["numeric", "openssh_portable"] = "numeric"
    example_version: str | None = None
    vendor_source: str | None = None
    versions: tuple[VersionTarget, ...] = ()

    @model_validator(mode="before")
    @classmethod
    def preserve_legacy_openssh_scheme(cls, value):
        if isinstance(value, dict) and "version_scheme" not in value:
            family = str(value.get("cpe", "")).lower().split(":")[2:5]
            if family == ["a", "openbsd", "openssh"]:
                return {**value, "version_scheme": "openssh_portable"}
        return value

    @model_validator(mode="after")
    def validate_version_targets(self) -> "ProductProfile":
        if self.cpe_aliases:
            names = (self.cpe, *self.cpe_aliases)
            if any(len(cpe.split(":")) != 13 or cpe.split(":")[:2] != ["cpe", "2.3"] for cpe in names):
                raise ValueError(f"Invalid CPE alias for {self.product_id}")
            if len(self.cpe_families) != len(names):
                raise ValueError(f"Duplicate CPE family for {self.product_id}")
        labels = {target.version.lower() for target in self.versions}
        cpes = {target.cpe.lower() for target in self.versions}
        if len(labels) != len(self.versions) or len(cpes) != len(self.versions):
            raise ValueError("Danh sách versions có nhãn phiên bản hoặc CPE trùng")
        for target in self.versions:
            parts = target.cpe.split(":", 6)
            if (
                len(parts) != 7
                or parts[:2] != ["cpe", "2.3"]
                or parts[2] not in {"a", "o", "h"}
                or tuple(parts[2:5]) not in self.cpe_families
                or parts[5] in {"", "*", "-"}
            ):
                raise ValueError(f"Version {target.version} cần CPE chính xác của {self.product_id}")
        return self

    @field_validator("product_id", "vendor", "product", "vendor_source")
    @classmethod
    def normalize_identifier(cls, value: str | None) -> str | None:
        return value.strip().lower() if value else value

    @field_validator("aliases")
    @classmethod
    def normalize_aliases(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item.strip().lower() for item in value if item.strip()))

    @property
    def all_aliases(self) -> tuple[str, ...]:
        cpe_products = tuple(cpe.split(":")[4] for cpe in self.cpe_aliases)
        return tuple(dict.fromkeys((self.product, self.display_name.lower(), *self.aliases, *cpe_products)))

    @property
    def cpe_families(self) -> dict[tuple[str, ...], str]:
        return {tuple(cpe.split(":")[2:5]): cpe for cpe in (self.cpe, *self.cpe_aliases)}

    @property
    def version_targets(self) -> tuple[VersionTarget, ...]:
        """Query each release under every configured CPE family."""
        targets = []
        for target in self.versions:
            exact = target.cpe.split(":")
            for family, cpe in self.cpe_families.items():
                if family == tuple(exact[2:5]):
                    targets.append(target)
                else:
                    parts = cpe.split(":")
                    parts[5:7] = exact[5:7]
                    targets.append(VersionTarget(version=target.version, cpe=":".join(parts)))
        return tuple(targets)

    def for_version(self, version: str) -> ProductProfile:
        """Select one exact NVD target without mutating the cached catalog."""
        version = version.strip().lower()
        for target in self.versions:
            if target.version.lower() == version:
                return self.model_copy(update={"versions": (target,)})

        # Portable OpenSSH stores p1 in the CPE update field, separately from 9.7.
        match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)+)(p[0-9]+)?", version)
        parts = self.cpe.split(":")
        if not match or len(parts) != 13 or parts[:2] != ["cpe", "2.3"] or parts[5] != "*":
            raise ValueError(f"Specify an exact version and CPE in the catalog for {self.product_id} {version!r}")
        release, update = match.groups()
        parts[5] = release
        if update:
            if self.version_scheme != "openssh_portable" or parts[6] != "*":
                raise ValueError(f"Unsupported update for {self.product_id}: {version!r}")
            parts[6] = update
        target = VersionTarget(version=version, cpe=":".join(parts))
        return self.model_copy(update={"versions": (target,)})


class ProductCatalog(BaseModel):
    model_config = ConfigDict(frozen=True)

    products: tuple[ProductProfile, ...]

    def by_id(self, product_id: str) -> ProductProfile:
        normalized = product_id.strip().lower()
        for profile in self.products:
            if profile.product_id == normalized:
                return profile
        supported = ", ".join(profile.product_id for profile in self.products)
        raise ValueError(f"Product {product_id!r} chưa được hỗ trợ. Có: {supported}")


def load_product_catalog(path: Path) -> ProductCatalog:
    with path.open("r", encoding="utf-8") as file:
        catalog = ProductCatalog.model_validate(json.load(file))
    identifiers = [profile.product_id for profile in catalog.products]
    if len(identifiers) != len(set(identifiers)):
        raise ValueError(f"Product catalog có product_id trùng lặp: {path}")
    if not catalog.products:
        raise ValueError(f"Product catalog không có product: {path}")
    return catalog


@lru_cache(maxsize=4)
def get_product_catalog(path: Path | None = None) -> ProductCatalog:
    selected = (path or DEFAULT_PRODUCT_CONFIG).resolve()
    return load_product_catalog(selected)


def add_product_arguments(parser: argparse.ArgumentParser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--product", nargs="+", metavar="VALUE",
        help="Product ID and optional release, e.g. --product openssh 9.7p1",
    )
    group.add_argument("--productlist", type=Path, metavar="FILE", help="Use every product in this JSON catalog")
    group.add_argument("--all-products", action="store_true", help=argparse.SUPPRESS)
    return group


def select_products(
    parser: argparse.ArgumentParser, args: argparse.Namespace, settings: Settings
) -> tuple[Settings, tuple[ProductProfile, ...]]:
    """Resolve the same catalog and exact CPE targets for crawl, process and prepare."""
    if args.productlist:
        settings = replace(settings, product_config_file=args.productlist.resolve())
    try:
        catalog = get_product_catalog(settings.product_config_file)
        if args.productlist or args.all_products:
            return settings, catalog.products
        values = args.product or [settings.default_product_id]
        if len(values) > 2:
            parser.error("Use --product ID [VERSION] or --productlist FILE")
        profile = catalog.by_id(values[0])
        if len(values) == 2:
            profile = profile.for_version(values[1])
        return settings, (profile,)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

"""NVD API adapter: raw collection and conversion to the common schema."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Iterable
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config.settings import MANIFEST_FILENAME, Settings
from config.products import ProductProfile, VersionTarget
from data_pipeline.schemas import (
    CVE_PATTERN, ConditionalCPE, NVDReference, SourceReference, VersionRule, VulnerabilityRecord,
)
from data_pipeline.versioning import derive_branch


def is_partial_crawl(manifest: dict[str, Any]) -> bool:
    """Recognize old limited runs even when the original writer marked them completed."""
    queries = manifest.get("version_queries") or manifest.get("cpe_queries") or []
    return manifest.get("status") == "partial" or any(
        row.get("stopped_early") or (
            row.get("downloaded") is not None and row.get("total_results") is not None
            and row["downloaded"] < row["total_results"]
        )
        for row in [manifest, *queries]
    )


NUMERIC_CNA_VERSION = re.compile(r"(?P<release>\d+(?:\.\d+)+)(?:p\d+|-[a-z][a-z0-9]*)?", re.I)


@dataclass(frozen=True)
class CrawlOptions:
    output_dir: Path | None = None
    limit: int | None = None

    def __post_init__(self) -> None:
        if self.limit is not None and self.limit < 1:
            raise ValueError("Crawl limit phải lớn hơn 0")


def get_source_adapter(settings: Settings, profile: ProductProfile) -> NVDAdapter:
    if settings.data_source != "nvd":
        raise ValueError(f"DATA_SOURCE={settings.data_source!r} chưa được hỗ trợ. Có: nvd")
    return NVDAdapter(settings, profile)


def cve_url(identifier: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{identifier}"


def nvd_references(record: dict[str, Any]) -> tuple[NVDReference, ...]:
    links: dict[str, set[str]] = {}
    for item in record.get("references") or ():
        url = item.get("url") if isinstance(item, dict) else None
        if not isinstance(url, str) or any(char.isspace() or ord(char) < 32 for char in url):
            continue
        try:
            parsed = urlsplit(url)
            if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username is not None:
                continue
        except ValueError:
            continue
        tags = item.get("tags")
        collected = links.setdefault(url, set())
        if isinstance(tags, list):
            collected.update(tag for tag in tags if isinstance(tag, str))
    return tuple(NVDReference(url=url, tags=tuple(sorted(tags))) for url, tags in links.items())


def cve_description(record: dict[str, Any]) -> str:
    descriptions = record.get("descriptions", [])
    for description in descriptions:
        if description.get("lang") == "en":
            return str(description.get("value", "")).strip()
    if descriptions:
        return str(descriptions[0].get("value", "")).strip()
    return ""


def cve_weaknesses(record: dict[str, Any]) -> tuple[str, ...]:
    return tuple(sorted({
        description["value"]
        for weakness in record.get("weaknesses", [])
        for description in weakness.get("description", [])
        if description.get("value")
    }))


def write_json_file(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as file:
            temporary_path = Path(file.name)
            json.dump(payload, file, ensure_ascii=False, indent=2)
            file.write("\n")
        temporary_path.replace(path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


class NVDAdapter:
    """Keep all NVD-specific request and response knowledge in one adapter."""

    def __init__(self, settings: Settings, profile: ProductProfile) -> None:
        self.settings = settings
        self.profile = profile

    @staticmethod
    def _save_json(path: Path, payload: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as file:
            json.dump(payload, file, ensure_ascii=False, indent=2)

    def _create_session(self) -> requests.Session:
        return self._create_session_for_settings(self.settings)

    @staticmethod
    def _create_session_for_settings(settings: Settings) -> requests.Session:
        retries = Retry(
            total=settings.source_max_retries,
            connect=settings.source_max_retries,
            read=settings.source_max_retries,
            status=settings.source_max_retries,
            backoff_factor=settings.source_retry_backoff,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET"}),
            respect_retry_after_header=True,
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retries)
        session = requests.Session()
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.headers.update(
            {
                "Accept": "application/json",
                "User-Agent": settings.source_user_agent,
            }
        )
        if settings.source_api_key:
            session.headers["apiKey"] = settings.source_api_key
        return session

    @classmethod
    def crawl_cve(cls, settings: Settings, cve_id: str, output_path: Path) -> None:
        """Save the full NVD response for a single CVE ID."""
        identifier = cve_id.strip().upper()
        if not CVE_PATTERN.fullmatch(identifier):
            raise ValueError(f"Invalid CVE ID: {cve_id}")

        session = cls._create_session_for_settings(settings)
        try:
            response = session.get(
                settings.source_api_url,
                params={"cveIds": identifier, "noRejected": ""},
                timeout=settings.source_request_timeout,
            )
            response.raise_for_status()
            payload = response.json()
        finally:
            session.close()

        try:
            returned_ids = [item["cve"]["id"] for item in payload["vulnerabilities"]]
        except (KeyError, TypeError) as exc:
            raise ValueError("NVD returned an invalid CVE response") from exc
        if returned_ids != [identifier]:
            raise ValueError(f"Expected exactly one NVD record for {identifier}")
        write_json_file(output_path, payload)

    def crawl(self, options: CrawlOptions | None = None) -> Path:
        selected = options or CrawlOptions()
        run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        run_dir = selected.output_dir or self.settings.raw_product_source_dir(
            self.profile.product_id, "nvd"
        ) / run_id
        if run_dir.exists() and any(run_dir.iterdir()):
            raise FileExistsError(f"Raw run là immutable và đã có dữ liệu: {run_dir}")
        run_dir.mkdir(parents=True, exist_ok=True)

        created_at = datetime.now(UTC).isoformat()
        page_files: list[str] = []
        queries: list[dict[str, Any]] = []
        manifest_path = run_dir / MANIFEST_FILENAME
        manifest_path.touch(exist_ok=False)

        def save_manifest(status: str, error: str | None = None) -> None:
            manifest: dict[str, Any] = {
                "source": self.settings.data_source,
                "status": status,
                "created_at": created_at,
                "updated_at": datetime.now(UTC).isoformat(),
                "product_id": self.profile.product_id,
                "target_vendor": self.profile.vendor,
                "target_product": self.profile.product,
                "target_cpe": self.profile.cpe,
                "api_url": self.settings.source_api_url,
                "requested_limit": selected.limit,
                "total_results": sum(query["total_results"] for query in queries),
                "downloaded": sum(query["downloaded"] for query in queries),
                "stopped_early": any(query["stopped_early"] for query in queries),
                "pages": page_files,
            }
            if self.profile.versions:
                manifest["version_queries"] = queries
            elif self.profile.cpe_aliases:
                manifest["cpe_queries"] = queries
            if error:
                manifest["error"] = error
            self._save_json(manifest_path, manifest)

        save_manifest("running")
        session = self._create_session()
        try:
            version_queries = [(target, target.cpe) for target in self.profile.version_targets]
            for target, cpe in version_queries or [
                (None, name) for name in self.profile.cpe_families.values()
            ]:
                filters = {"cpeName": cpe, "isVulnerable": ""} if target else {"virtualMatchString": cpe}
                query: dict[str, Any] = {
                    "version": target.version if target else None,
                    "cpe": cpe,
                    "total_results": 0,
                    "downloaded": 0,
                    "stopped_early": False,
                    "pages": [],
                }
                queries.append(query)
                seen_cves: set[str] = set()
                while True:
                    downloaded = query["downloaded"]
                    page_size = self.settings.source_page_size
                    if selected.limit is not None:
                        page_size = min(page_size, selected.limit - downloaded)
                    if page_files:
                        time.sleep(self.settings.source_request_delay)
                    response = session.get(
                        self.settings.source_api_url,
                        params={
                            **filters,
                            "resultsPerPage": page_size,
                            "startIndex": downloaded,
                            "noRejected": "",
                        },
                        timeout=self.settings.source_request_timeout,
                    )
                    response.raise_for_status()
                    payload = response.json()
                    total_results, page_count = self._validate_page(payload, query, selected.limit, seen_cves)
                    page_name = f"page_{len(page_files) + 1:04d}.json"
                    self._save_json(run_dir / page_name, payload)
                    page_files.append(page_name)
                    query["pages"].append(page_name)
                    query["total_results"] = total_results
                    query["downloaded"] += page_count
                    query["stopped_early"] = (
                        query["downloaded"] == selected.limit and query["downloaded"] < total_results
                    )
                    save_manifest("running")
                    print(f"{target.version if target else self.profile.product_id}: "
                          f"{query['downloaded']}/{total_results} records")
                    if query["downloaded"] == total_results or query["stopped_early"]:
                        break
        except Exception as exc:
            save_manifest("failed", f"{type(exc).__name__}: {exc}")
            raise
        finally:
            session.close()

        save_manifest("partial" if any(query["stopped_early"] for query in queries) else "completed")
        return run_dir

    @staticmethod
    def _validate_page(
        payload: Any, query: dict[str, Any], limit: int | None, seen_cves: set[str],
    ) -> tuple[int, int]:
        if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
            raise ValueError("NVD API response cần có danh sách vulnerabilities")
        cpe = query["cpe"]
        downloaded = query["downloaded"]
        total_results = payload.get("totalResults")
        page_count = len(payload["vulnerabilities"])
        next_offset = downloaded + page_count
        if (
            type(total_results) is not int
            or total_results < next_offset
            or (query["pages"] and total_results != query["total_results"])
            or payload.get("startIndex", downloaded) != downloaded
            or (page_count == 0 and downloaded < total_results)
            or (limit is not None and next_offset > limit)
        ):
            raise ValueError(f"NVD trả về trang không nhất quán cho {cpe} tại offset {downloaded}")
        for item in payload["vulnerabilities"]:
            cve = str(item["cve"]["id"]).upper()
            if not CVE_PATTERN.fullmatch(cve) or cve in seen_cves:
                raise ValueError(f"NVD trả về CVE không hợp lệ hoặc bị trùng cho {cpe}: {cve}")
            seen_cves.add(cve)
        return total_results, page_count

    def process(self, input_path: Path, output_path: Path) -> int:
        run_dir = input_path if input_path.is_dir() else input_path.parent
        manifest_path = run_dir / MANIFEST_FILENAME
        retrieved_at = None
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if is_partial_crawl(manifest):
                raise ValueError("Incomplete NVD crawl. Repeat the crawl without --limit.")
            retrieved_at = manifest.get("updated_at") or manifest.get("created_at")
            if manifest.get("version_queries") and not self.profile.versions:
                raise ValueError("This crawl is version-specific. Repeat the same --product ID VERSION or --productlist FILE.")
        if self.profile.versions:
            records = self._normalize_version_queries(input_path, retrieved_at)
        else:
            records = self._normalize_product_query(input_path, retrieved_at)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8", newline="\n") as file:
            for record_id in sorted(records):
                file.write(records[record_id].model_dump_json() + "\n")
        return len(records)

    def _normalize_product_query(
        self, input_path: Path, retrieved_at: str | None = None,
    ) -> dict[str, VulnerabilityRecord]:
        records_by_id: dict[str, VulnerabilityRecord] = {}
        for page_path, raw in self.read_product_records(input_path):
            record = self._normalize(raw, page_path, retrieved_at=retrieved_at)
            records_by_id[record.vulnerability_id] = record
        return records_by_id

    def normalize_file(self, path: Path) -> list[VulnerabilityRecord]:
        """Normalize one NVD page using the version evidence in its CVE records."""
        if not path.is_file():
            raise FileNotFoundError(f"NVD JSON file not found: {path}")
        records = self._normalize_product_query(path)
        return [records[cve] for cve in sorted(records)]

    def read_product_records(self, input_path: Path) -> Iterable[tuple[Path, dict[str, Any]]]:
        """Read original CVE objects from a product-level crawl."""
        page_files = self._find_page_files(input_path)
        if not page_files:
            raise FileNotFoundError(f"Không tìm thấy page_*.json trong {input_path}")

        for page_path in page_files:
            with page_path.open("r", encoding="utf-8") as file:
                page = json.load(file)
            if not isinstance(page, dict) or not isinstance(page.get("vulnerabilities"), list):
                raise ValueError(f"Expected an NVD response with a vulnerabilities array: {page_path}")
            for item in page["vulnerabilities"]:
                if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
                    raise ValueError(f"Expected a CVE object in each NVD vulnerability: {page_path}")
                yield page_path, item["cve"]

    @classmethod
    def for_saved_run(cls, settings: Settings, profile: ProductProfile, run_dir: Path) -> NVDAdapter:
        """Reconstruct a published single-release override without changing the catalog."""
        manifest = json.loads((run_dir / MANIFEST_FILENAME).read_bytes())
        if manifest.get("product_id", profile.product_id) != profile.product_id:
            raise ValueError(f"Unexpected product in {run_dir}")
        queries = manifest.get("version_queries") or []
        versions = {query["version"] for query in queries}
        if len(versions) == 1:
            profile = profile.for_version(versions.pop())
        elif not queries:
            profile = profile.model_copy(update={"versions": ()})
        return cls(settings, profile)

    def read_version_queries(
        self, run_dir: Path, *, require_complete: bool = False
    ) -> Iterable[tuple[VersionTarget, dict[str, tuple[Path, dict[str, Any]]]]]:
        """Read the raw CVE membership for each configured CPE from one NVD run."""
        manifest = json.loads((run_dir / MANIFEST_FILENAME).read_text(encoding="utf-8"))
        if is_partial_crawl(manifest):
            raise ValueError("Incomplete NVD crawl. Repeat the crawl without --limit.")
        queries = manifest.get("version_queries")
        if (manifest.get("status") != "completed" or manifest.get("product_id") != self.profile.product_id
                or not queries):
            raise ValueError(f"{run_dir} cần là completed run crawl theo CPE từng phiên bản")
        targets = [VersionTarget(version=query["version"], cpe=query["cpe"]) for query in queries]
        expected_targets = self.profile.version_targets
        if len(targets) != len(expected_targets) or set(targets) != set(expected_targets):
            raise ValueError(f"Version/CPE trong {run_dir} khác cấu hình hiện tại. Hãy crawl lại.")
        used_pages: set[str] = set()
        for target, query in zip(targets, queries, strict=True):
            records: dict[str, tuple[Path, dict[str, Any]]] = {}
            pages = query["pages"]
            if not pages:
                raise ValueError(f"{run_dir} thiếu trang cho {target.version}")
            for name in pages:
                if not re.fullmatch(r"page_[0-9]+\.json", name) or name in used_pages:
                    raise ValueError(f"Tên page không hợp lệ hoặc bị trùng trong {run_dir}: {name}")
                used_pages.add(name)
                path = run_dir / name
                page = json.loads(path.read_text(encoding="utf-8"))
                if (page["totalResults"] != query["total_results"]
                        or page.get("startIndex", len(records)) != len(records)):
                    raise ValueError(f"Offset hoặc tổng số CVE trong raw page khác manifest: {path}")
                for item in page["vulnerabilities"]:
                    record = item["cve"]
                    cve = record["id"].upper()
                    if not CVE_PATTERN.fullmatch(cve) or cve in records:
                        raise ValueError(f"CVE không hợp lệ hoặc bị trùng trong {path}: {cve}")
                    records[cve] = (path, record)
            if len(records) != query["downloaded"] or len(records) > query["total_results"]:
                raise ValueError(f"Số CVE trong raw page khác manifest cho {target.version}: {run_dir}")
            if require_complete and len(records) != query["total_results"]:
                raise ValueError(f"Crawl {target.version} chưa đủ CVE trong {run_dir}. Hãy crawl lại bỏ --limit.")
            yield target, records

    def _normalize_version_queries(
        self, run_dir: Path, retrieved_at: str | None = None,
    ) -> dict[str, VulnerabilityRecord]:
        source_records: dict[str, tuple[Path, dict[str, Any]]] = {}
        rules: dict[str, list[VersionRule]] = {}
        for target, records in self.read_version_queries(run_dir):
            for cve, source_record in records.items():
                source_records.setdefault(cve, source_record)
                rules.setdefault(cve, []).append(VersionRule(
                    source_id=f"nvd:{cve}",
                    authority="nvd",
                    status="affected",
                    exact_versions=(target.version,),
                    literal_exact=True,
                    evidence_text=(
                        f"NVD CVE API returned this CVE for {target.cpe} with isVulnerable. "
                        "This is snapshot query membership, not proof that every deployment is affected."
                    ),
                ))
        return {
            cve: self._normalize(raw, path, rules[cve], retrieved_at=retrieved_at)
            for cve, (path, raw) in source_records.items()
        }

    @staticmethod
    def _find_page_files(input_path: Path) -> list[Path]:
        if input_path.is_file():
            return [input_path]
        return sorted(input_path.glob("**/page_*.json"))

    @staticmethod
    def _cvss_versions(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
        metrics = record.get("metrics", {})
        priorities = (
            "cvssMetricV40",
            "cvssMetricV31",
            "cvssMetricV30",
            "cvssMetricV2",
        )
        response = {}
        for metric_name in priorities:
            entries = metrics.get(metric_name, [])
            if not entries:
                continue
            entry = min(entries, key=lambda item: (
                item.get("type") != "Primary", item.get("source") != "nvd@nist.gov", item.get("source") or "",
            ))
            data = entry.get("cvssData", {})
            version = data.get("version")
            if version is None:
                continue
            response[version] = {
                "version": data.get("version"),
                "score": data.get("baseScore"),
                "severity": data.get("baseSeverity") or entry.get("baseSeverity"),
                "vector": data.get("vectorString"),
            }
        return response

    @classmethod
    def _walk_cpe_matches(
        cls, value: Any, conditions: tuple[str, ...] = (),
    ) -> Iterable[tuple[dict[str, Any], tuple[str, ...]]]:
        """Keep logical restrictions attached to each match instead of flattening them."""
        if isinstance(value, dict):
            restrictions = list(conditions)
            operator = str(value.get("operator", "OR")).upper()
            if operator == "AND":
                restrictions.append("NVD AND configuration requires additional conditions not modeled by version rules.")
            elif operator != "OR":
                restrictions.append(f"NVD configuration operator {operator!r} is unsupported.")
            if value.get("negate"):
                restrictions.append("NVD negated configuration is not modeled by version rules.")
            for match in value.get("cpeMatch", []):
                if isinstance(match, dict):
                    yield match, tuple(restrictions)
            for key in ("nodes", "children"):
                yield from cls._walk_cpe_matches(value.get(key, []), tuple(restrictions))
        elif isinstance(value, list):
            for child in value:
                yield from cls._walk_cpe_matches(child, conditions)

    def _cpe_limitations(self, criteria: str) -> tuple[str, ...]:
        """Only reduce CPEs whose non-version constraints are covered by the profile."""
        parts = criteria.split(":")
        profile_parts = self.profile.cpe_families.get(tuple(parts[2:5]), self.profile.cpe).split(":")
        if len(parts) != 13 or parts[:2] != ["cpe", "2.3"] or "\\" in criteria or len(profile_parts) != 13:
            return ("Malformed or escaped CPE requires source review; no unconditional version rule was created.",)
        notes: list[str] = []
        for index, name in ((2, "part"), (6, "update"), (7, "edition"), (8, "language"),
                            (9, "software edition"), (10, "target software"), (11, "target hardware"),
                            (12, "other")):
            constraint = parts[index].casefold()
            if index == 6 and self.profile.version_scheme == "openssh_portable" and (
                constraint == "-" or re.fullmatch(r"p[0-9]+", constraint)
            ):
                continue
            if constraint != "*" and constraint != profile_parts[index].casefold():
                notes.append(f"NVD CPE {name}={parts[index]!r} is outside the profile's modeled conditions.")
        if any("*" in part or "?" in part for part in parts[5:] if part != "*"):
            notes.append("NVD CPE component patterns are not modeled by numeric version rules.")
        return tuple(notes)

    def _version_rules(self, record: dict[str, Any]) -> list[VersionRule]:
        return self._configuration_rules(record)[0]

    def _candidate_ranges(self, record: dict[str, Any], source_id: str) -> tuple[VersionRule, ...]:
        """Build conservative scope hints for CVEs without CPE configurations."""
        families = self.profile.cpe_families
        vendors = {self.profile.vendor, *(family[1] for family in families)}
        products = set(self.profile.all_aliases)
        ranges = []
        for affected in record.get("affected") or []:
            for product in affected.get("affectedData") or []:
                if (str(product.get("vendor")).casefold() not in vendors
                        or str(product.get("product")).casefold() not in products):
                    continue
                versions = product.get("versions")
                if product.get("defaultStatus") != "unaffected" or not versions:
                    return ()
                for entry in versions:
                    status = entry.get("status")
                    if status == "unaffected":
                        continue
                    if (status != "affected" or entry.get("changes")
                            or entry.get("versionType") not in {None, "custom", "semver"}):
                        return ()
                    start = NUMERIC_CNA_VERSION.fullmatch(str(entry.get("version")))
                    before, through = entry.get("lessThan"), entry.get("lessThanOrEqual")
                    end = NUMERIC_CNA_VERSION.fullmatch(str(before or through)) if before or through else None
                    if not start or (before and through) or ((before or through) and not end):
                        return ()
                    # Treat a suffixed end as inclusive on the numeric release to preserve uncertain matches.
                    exclusive = before and end and before == end["release"]
                    ranges.append(VersionRule(
                        source_id=source_id, authority="nvd", status="affected",
                        exact_versions=() if end else (start["release"],),
                        version_start_including=start["release"] if end else None,
                        version_end_excluding=end["release"] if exclusive else None,
                        version_end_including=end["release"] if end and not exclusive else None,
                    ))
        return tuple(dict.fromkeys(ranges))

    def _routeros_condition(
        self, rule: VersionRule, parts: list[str], conditions: tuple[str, ...],
    ) -> ConditionalCPE | None:
        """Retain positive RouterOS branches without flattening unrelated or negated CPEs."""
        if self.profile.product_id != "routeros" or len(parts) != 13 or parts[:3] != ["cpe", "2.3", "o"]:
            return None
        if any(not item.startswith("NVD AND configuration") for item in conditions):
            return None
        if any(parts[i] != "*" for i in (7, 8, 10, 11, 12)):
            return None
        if any(not re.fullmatch(r"\*|[a-zA-Z0-9._-]+", x) for x in (parts[5], parts[6], parts[9])):
            return None
        edition = parts[9].casefold() if parts[9] != "*" else None
        update = parts[6].casefold() if parts[6] != "*" else None
        dates = {}
        for field in ("version_start_including", "version_start_excluding",
                      "version_end_including", "version_end_excluding"):
            value = getattr(rule, field)
            if value and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                dates[field] = value
        if not (conditions or edition or update or dates):
            return None
        # A calendar date cannot be compared numerically with a RouterOS release.
        # Retain any other numeric bounds, and require a separate date check.
        if dates:
            updates = dict.fromkeys(dates)
            bounded = any(v for k, v in rule.model_dump().items()
                          if k.startswith("version_") and k not in dates)
            updates["all_versions"] = not bounded and not rule.exact_versions
            rule = rule.model_copy(update=updates)
        return ConditionalCPE(
            scope=rule, software_edition=edition, update=update, requires_environment=bool(conditions),
            date_bounds=tuple(f"{field}={value}" for field, value in dates.items()),
        )

    def _configuration_rules(
        self, record: dict[str, Any], *, pending: list[ConditionalCPE] | None = None,
    ) -> tuple[list[VersionRule], tuple[str, ...]]:
        rules: list[VersionRule] = []
        limitations: list[str] = []
        seen: set[str] = set()
        product_families = {family[1:] for family in self.profile.cpe_families}
        for match, conditions in self._walk_cpe_matches(record.get("configurations", [])):
            criteria = str(match.get("criteria", ""))
            parts = criteria.split(":")
            is_target = tuple(part.lower() for part in parts[3:5]) in product_families
            if not is_target:
                continue
            # In NVD logical configurations, vulnerable=false commonly denotes a
            # required environment component; it is not proof that the target
            # product/version is safe.
            if match.get("vulnerable") is not True:
                if type(match.get("vulnerable", False)) is not bool:
                    limitations.append("NVD vulnerable flag is not a boolean; source review is required.")
                continue

            unsupported = (*conditions, *self._cpe_limitations(criteria))
            if unsupported:
                limitations.extend(unsupported)
                if self.profile.product_id != "routeros" or len(parts) != 13 or "\\" in criteria:
                    continue

            exact = parts[5]
            if exact in {"", "-"}:
                limitations.append("NVD CPE version is empty or not applicable ('-'), not all versions; no unconditional version rule was created.")
                continue
            exact_versions = () if exact == "*" else (exact,)
            has_version_range = any(
                match.get(field)
                for field in ("versionStartIncluding", "versionStartExcluding",
                              "versionEndIncluding", "versionEndExcluding")
            )
            rule = VersionRule(
                source_id="nvd:pending",
                authority="nvd",
                status="affected",
                branch=derive_branch(exact) if exact_versions else None,
                cpe_update=parts[6].casefold() if self.profile.version_scheme == "openssh_portable" else None,
                cpe_exact_within_range=bool(exact_versions) and has_version_range,
                all_versions=not exact_versions and not has_version_range,
                exact_versions=exact_versions,
                version_start_including=match.get("versionStartIncluding"),
                version_start_excluding=match.get("versionStartExcluding"),
                version_end_including=match.get("versionEndIncluding"),
                version_end_excluding=match.get("versionEndExcluding"),
                evidence_text=f"NVD CPE configuration {criteria}",
                priority=2,
            )
            condition = self._routeros_condition(rule, parts, conditions)
            if condition is not None:
                if pending is not None:
                    pending.append(condition)
                if condition.date_bounds:
                    limitations.append("A RouterOS date boundary requires independent release-date evidence.")
            if condition is not None or unsupported:
                continue
            fingerprint = rule.model_dump_json()
            if fingerprint not in seen:
                rules.append(rule)
                seen.add(fingerprint)
        return rules, tuple(dict.fromkeys(limitations))

    def _normalize(
        self,
        record: dict[str, Any],
        raw_path: Path | None = None,
        version_rules: Iterable[VersionRule] | None = None,
        *,
        retrieved_at: str | None = None,
    ) -> VulnerabilityRecord:
        vulnerability_id = str(record.get("id", "")).upper()
        source_id = f"nvd:{vulnerability_id}"
        pending: list[ConditionalCPE] = []
        configuration_rules, limitations = self._configuration_rules(record, pending=pending)
        # An exact API query may have wildcard edition/update fields. Its membership
        # alone cannot satisfy the extra RouterOS configuration requirements.
        query_rules = tuple(version_rules) if version_rules is not None else ()
        if self.profile.product_id == "routeros" and (pending or limitations):
            version_rules = None
        elif version_rules is not None:
            version_rules = query_rules
        if version_rules is not None:
            limitations = (*limitations, "Exact-CPE applicability reflects membership in the saved NVD query. Platform, configuration and deployment conditions still require source review.")
        rules = tuple(
            rule.model_copy(update={"source_id": source_id})
            for rule in (configuration_rules if version_rules is None else version_rules)
        )
        cvss_versions = self._cvss_versions(record)
        source = SourceReference(
            source_id=source_id,
            authority="nvd",
            source_type="nvd_cve",
            url=cve_url(vulnerability_id),
            title=f"NVD record for {vulnerability_id}",
            published=record.get("published"),
            updated=record.get("lastModified"),
            retrieved_at=retrieved_at,
            raw_path=self.settings.source_file_reference(raw_path) if raw_path else None,
        )
        return VulnerabilityRecord(
            record_id=f"{self.profile.product_id}:{vulnerability_id}",
            vulnerability_id=vulnerability_id,
            product_id=self.profile.product_id,
            vendor=self.profile.vendor,
            product=self.profile.product,
            display_name=self.profile.display_name,
            description=cve_description(record),
            published=record.get("published"),
            status=record.get("vulnStatus"),
            cvss=next(iter(cvss_versions.values()), None),
            cvss_by_version=cvss_versions,
            nvd_configurations_present=bool(record.get("configurations")),
            nvd_references=nvd_references(record),
            nvd_query_versions=tuple(dict.fromkeys(
                version for rule in query_rules if rule.literal_exact and rule.status == "affected"
                for version in rule.exact_versions
            )),
            conditional_cpes=tuple(dict.fromkeys(
                item.model_copy(update={"scope": item.scope.model_copy(update={"source_id": source_id})})
                for item in pending
            )),
            nvd_candidate_ranges=(self._candidate_ranges(record, source_id)
                                  if not record.get("configurations") else ()),
            weaknesses=cve_weaknesses(record),
            sources=(source,),
            applicability=rules,
            effective_rules=rules,
            applicability_notes=limitations,
        )

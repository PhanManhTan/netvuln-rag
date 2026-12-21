from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import requests

from config.settings import Settings
from config.products import ProductCatalog, ProductProfile, VersionTarget, get_product_catalog
from data_pipeline import crawl, prepare
from data_pipeline import process as process_cli
from data_pipeline.crawl import crawl_product
from data_pipeline.nvd import CrawlOptions, NVDAdapter
from data_pipeline.chunker import create_chunks
from data_pipeline.schemas import VersionRule
from data_pipeline.versioning import VersionMatcher
from rag.retrieval.models import MatchStatus
from rag.retrieval.retriever import Retriever
from evaluation import build as build_questions
from evaluation.dataset import load_questions


def test_nginx_cpe_alias_is_normalized_under_the_shared_product(tmp_path: Path) -> None:
    nginx = get_product_catalog(Path("src/config/products.json")).by_id("nginx")
    adapter = NVDAdapter(make_settings(tmp_path), nginx)
    cve = adapter._normalize({
        "id": "CVE-2024-0001",
        "configurations": [{"nodes": [{"cpeMatch": [
            {"criteria": nginx.cpe_aliases[0], "vulnerable": True,
             "versionStartIncluding": "1.24.0", "versionEndExcluding": "1.27.0"},
            {"criteria": "cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*", "vulnerable": True},
        ]}]}],
    })
    assert cve.product_id == "nginx"
    assert len(cve.applicability) == 1
    assert VersionMatcher().evaluate_record(cve, "1.26.3").status == MatchStatus.AFFECTED


class FakeResponse:
    def __init__(
        self,
        payload: dict[str, Any] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.payload = payload or {}
        self.error = error

    def raise_for_status(self) -> None:
        if self.error:
            raise self.error

    def json(self) -> dict[str, Any]:
        return self.payload


class FakeSession:
    def __init__(self, responses: list[FakeResponse]) -> None:
        self.responses = iter(responses)
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    def get(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"url": url, **kwargs})
        return next(self.responses)

    def close(self) -> None:
        self.closed = True


def make_settings(tmp_path: Path, page_size: int = 2) -> Settings:
    return Settings(
        raw_data_dir=tmp_path / "raw",
        processed_data_dir=tmp_path / "processed",
        source_page_size=page_size,
        source_request_delay=0,
        source_request_timeout=15,
    )


def vulnerability(identifier: str, **record: Any) -> dict[str, Any]:
    return {"cve": {"id": identifier, **record}}


def profile() -> ProductProfile:
    return ProductProfile(
        product_id="fortios",
        vendor="fortinet",
        product="fortios",
        display_name="Fortinet FortiOS",
        aliases=("fortios",),
        cpe="cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
        vendor_source="fortiguard",
    )


def test_crawl_paginates_and_respects_record_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = FakeSession(
        [
            FakeResponse(
                {
                    "totalResults": 10,
                    "vulnerabilities": [
                        vulnerability("CVE-2024-0001"),
                        vulnerability("CVE-2024-0002"),
                    ],
                }
            ),
            FakeResponse(
                {
                    "totalResults": 10,
                    "vulnerabilities": [vulnerability("CVE-2024-0003")],
                }
            ),
        ]
    )
    adapter = NVDAdapter(make_settings(tmp_path), profile())
    monkeypatch.setattr(adapter, "_create_session", lambda: session)
    run_dir = tmp_path / "sample-run"

    result = adapter.crawl(CrawlOptions(output_dir=run_dir, limit=3))

    assert result == run_dir
    assert [call["params"]["startIndex"] for call in session.calls] == [0, 2]
    assert [call["params"]["resultsPerPage"] for call in session.calls] == [2, 1]
    assert session.closed is True
    assert (run_dir / "page_0001.json").exists()
    assert (run_dir / "page_0002.json").exists()

    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "partial"
    with pytest.raises(ValueError, match="--limit"):
        adapter.process(run_dir, tmp_path / "partial.jsonl")
    with pytest.raises(ValueError, match="--limit"):
        process_cli.select_run(tmp_path, run_dir.name)
    (run_dir / "manifest.json").write_text(json.dumps({**manifest, "status": "completed"}))
    with pytest.raises(FileNotFoundError):
        process_cli.select_run(tmp_path, "latest")
    assert manifest["requested_limit"] == 3
    assert manifest["downloaded"] == 3
    assert manifest["total_results"] == 10
    assert manifest["stopped_early"] is True
    assert manifest["product_id"] == "fortios"
    assert manifest["pages"] == ["page_0001.json", "page_0002.json"]


def test_crawl_records_failure_in_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = FakeSession([FakeResponse(error=requests.HTTPError("rate limited"))])
    adapter = NVDAdapter(make_settings(tmp_path), profile())
    monkeypatch.setattr(adapter, "_create_session", lambda: session)
    run_dir = tmp_path / "failed-run"

    with pytest.raises(requests.HTTPError, match="rate limited"):
        adapter.crawl(CrawlOptions(output_dir=run_dir, limit=1))

    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "failed"
    assert manifest["downloaded"] == 0
    assert manifest["error"] == "HTTPError: rate limited"
    assert session.closed is True


def test_crawl_rejects_duplicate_cve_across_pages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    session = FakeSession([
        FakeResponse({"totalResults": 2, "startIndex": 0, "vulnerabilities": [vulnerability("CVE-2024-0001")]}),
        FakeResponse({"totalResults": 2, "startIndex": 1, "vulnerabilities": [vulnerability("cve-2024-0001")]}),
    ])
    adapter = NVDAdapter(make_settings(tmp_path, page_size=1), profile())
    monkeypatch.setattr(adapter, "_create_session", lambda: session)
    run_dir = tmp_path / "duplicate"

    with pytest.raises(ValueError, match="bị trùng"):
        adapter.crawl(CrawlOptions(output_dir=run_dir))

    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "failed"
    assert manifest["pages"] == ["page_0001.json"]


def test_crawl_limit_must_be_positive() -> None:
    with pytest.raises(ValueError, match="lớn hơn 0"):
        CrawlOptions(limit=0)


def test_nvd_range_crossing_minor_releases_is_not_forced_into_start_branch(tmp_path: Path) -> None:
    adapter = NVDAdapter(make_settings(tmp_path), profile())
    record = {
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
                                "vulnerable": True,
                                "versionStartIncluding": "6.0",
                                "versionEndIncluding": "6.4.12",
                            }
                        ]
                    }
                ]
            }
        ]
    }
    rule = adapter._version_rules(record)[0]
    assert rule.branch is None


@pytest.mark.parametrize(
    ("configuration", "limitation"),
    [
        ({"operator": "AND", "nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": True}]}]}, "AND"),
        ({"nodes": [{"negate": True, "cpeMatch": [{"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": True}]}]}, "negated"),
        ({"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:windows:*:*", "vulnerable": True}]}]}, "target software"),
        ({"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:o:fortinet:fortios:7.2:p1:*:*:*:*:*:*", "vulnerable": True}]}]}, "update"),
        ({"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": True}]}]}, "part"),
        ({"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:o:fortinet:fortios:7.2.*:*:*:*:*:*:*:*", "vulnerable": True}]}]}, "patterns"),
        ({"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:o:fortinet:fortios:-:*:*:*:*:*:*:*", "vulnerable": True}]}]}, "not applicable"),
        ({"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:o:fortinet:fortios::*:*:*:*:*:*:*", "vulnerable": True}]}]}, "empty"),
        ({"nodes": [{"cpeMatch": [{"criteria": "invalid:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": True}]}]}, "Malformed"),
        ({"nodes": [{"cpeMatch": [{"criteria": r"cpe:2.3:o:fortinet:fortios:7.2:p\:1:*:*:*:*:*:*", "vulnerable": True}]}]}, "escaped"),
        ({"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": "false"}]}]}, "not a boolean"),
    ],
)
def test_conditional_cpe_is_preserved_as_unknown_instead_of_unconditional_rule(tmp_path: Path, configuration, limitation) -> None:
    adapter = NVDAdapter(make_settings(tmp_path), profile())
    normalized = adapter._normalize({"id": "CVE-2024-0001", "configurations": [configuration]})

    assert normalized.applicability == ()
    assert any(limitation in note for note in normalized.applicability_notes)
    decision = VersionMatcher().evaluate_record(normalized, "7.2.7")
    assert decision.status == MatchStatus.UNKNOWN
    assert limitation in decision.reason
    overview, = create_chunks(normalized)
    assert limitation in overview.text


def test_environment_cpe_is_not_a_not_affected_assertion(tmp_path: Path) -> None:
    adapter = NVDAdapter(make_settings(tmp_path), profile())
    normalized = adapter._normalize({"id": "CVE-2024-0001", "configurations": [{"nodes": [{"cpeMatch": [{
        "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": False,
    }]}]}]})

    assert normalized.applicability == ()
    assert VersionMatcher().evaluate_record(normalized, "7.2.7").status == MatchStatus.UNKNOWN


def test_exact_query_membership_keeps_deployment_caveat(tmp_path: Path) -> None:
    adapter = NVDAdapter(make_settings(tmp_path), profile())
    normalized = adapter._normalize(
        {"id": "CVE-2024-0001", "configurations": [{"operator": "AND", "nodes": []}]},
        version_rules=[VersionRule(source_id="pending", authority="nvd", status="affected", exact_versions=("7.2.7",), literal_exact=True)],
    )
    assert VersionMatcher().evaluate_record(normalized, "7.2.7").status == MatchStatus.AFFECTED
    assert any("saved NVD query" in note for note in normalized.applicability_notes)
    assert "deployment" in create_chunks(normalized)[0].text


def test_exact_cpe_crawl_drives_retrieval_and_evaluation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first = VersionTarget(version="9.7p1", cpe="cpe:2.3:a:demo:ssh:9.7:p1:*:*:*:*:*:*")
    second = VersionTarget(version="9.8p1", cpe="cpe:2.3:a:demo:ssh:9.8:p1:*:*:*:*:*:*")
    product = ProductProfile(
        product_id="demo-ssh", vendor="demo", product="ssh", display_name="Demo SSH",
        cpe="cpe:2.3:a:demo:ssh:*:*:*:*:*:*:*:*", versions=(first, second),
    )
    catalog_path = tmp_path / "products.json"
    catalog_path.write_text(ProductCatalog(products=(product,)).model_dump_json(), encoding="utf-8")
    settings = replace(
        make_settings(tmp_path, page_size=1),
        product_config_file=catalog_path,
        artifacts_dir=tmp_path / "artifacts",
    )
    shared = "CVE-2024-0001"
    first_only = "CVE-2024-0002"
    description = "An unchecked resource allocation can exhaust available memory."
    weaknesses = [{"description": [{"value": "CWE-400"}, {"value": "NVD-CWE-Other"}]}]
    shared_record = vulnerability(
        shared,
        descriptions=[{"lang": "en", "value": description}],
        weaknesses=weaknesses,
        lastModified="2026-01-02T00:00:00.000",
    )
    session = FakeSession([
        FakeResponse({"totalResults": 2, "vulnerabilities": [shared_record]}),
        FakeResponse({"totalResults": 2, "vulnerabilities": [vulnerability(first_only, weaknesses=weaknesses)]}),
        FakeResponse({"totalResults": 1, "vulnerabilities": [shared_record]}),
    ])
    monkeypatch.setattr(NVDAdapter, "_create_session", lambda self: session)

    run_dir = crawl_product(product, settings=settings)["nvd"]
    assert [call["params"]["cpeName"] for call in session.calls] == [first.cpe, first.cpe, second.cpe]
    assert [call["params"]["startIndex"] for call in session.calls] == [0, 1, 0]
    assert all("isVulnerable" in call["params"] for call in session.calls)
    monkeypatch.setattr(process_cli, "get_settings", lambda: settings)
    monkeypatch.setattr("sys.argv", ["data_pipeline.process", "--normalize-only", "--all-products"])
    assert process_cli.main() == 0
    normalized, = process_cli.load_processed_manifest(settings, settings.normalized_manifest)["products"]
    assert "chunks_path" not in normalized
    assert not settings.processed_manifest.exists()

    monkeypatch.setattr(process_cli, "get_settings", lambda: replace(settings, raw_data_dir=tmp_path / "missing-raw"))
    monkeypatch.setattr("sys.argv", ["data_pipeline.process", "--chunks-only"])
    assert process_cli.main() == 0
    processed, = process_cli.load_processed_manifest(settings)["products"]
    assert processed["input_runs"] == normalized["input_runs"]
    assert processed["structured_sha256"] == normalized["structured_sha256"]
    assert processed["record_count"] == 2
    structured_path = Path(processed["structured_path"])
    chunks_path = Path(processed["chunks_path"])
    assert structured_path.parts[0] == chunks_path.parts[0] == "snapshots"
    assert structured_path.parts[1] == chunks_path.parts[1]
    assert structured_path.parts[2:] == ("structured", "demo-ssh", "vulnerabilities.jsonl")
    assert chunks_path.parts[2:] == ("chunks", "demo-ssh", "chunks.jsonl")
    first_record = json.loads(
        (settings.processed_data_dir / structured_path).read_text(encoding="utf-8").splitlines()[0]
    )
    assert first_record["sources"][0]["raw_path"] == f"raw/demo-ssh/nvd/{run_dir.name}/page_0001.json"
    assert "last_modified" not in first_record
    assert first_record["sources"][0]["updated"] == shared_record["cve"]["lastModified"]
    assert first_record["nvd_query_versions"] == [
        version for rule in first_record["effective_rules"] for version in rule["exact_versions"]
    ]
    assert "fixed_versions" not in first_record["effective_rules"][0]
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert first_record["sources"][0]["retrieved_at"] == manifest["updated_at"]

    monkeypatch.setattr(build_questions, "get_settings", lambda: settings)
    monkeypatch.setattr("sys.argv", ["build_questions"])
    assert build_questions.main() == 0
    rows = {row["id"]: row for row in load_questions(settings.evaluation_questions_file)}

    newer_run = run_dir.with_name("99999999-newer-run")
    newer_run.mkdir()
    (newer_run / "manifest.json").write_text('{"status":"completed"}', encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["build_questions", "--from-processed"])
    assert build_questions.main() == 0
    assert {row["id"]: row for row in load_questions(settings.evaluation_questions_file)} == rows

    inventory = rows["demo-ssh-9.7p1-inventory"]
    assert inventory["expected_cves"] == [shared, first_only]
    assert inventory["raw_run_id"] == run_dir.name
    absent = rows["demo-ssh-9.8p1-cve-2024-0002"]
    assert absent["expected_status"] == "insufficient_evidence"
    assert absent["expected_cves"] == []
    detail = rows["demo-ssh-detail-cve-2024-0001"]
    assert detail["reference_answer"] == description
    semantic = rows["demo-ssh-semantic-cwe-400"]
    assert semantic["expected_cves"] == [shared, first_only]
    assert shared not in semantic["question"] and first_only not in semantic["question"]
    assert sum(row["question_type"] == "semantic" for row in rows.values()) == 1

    retriever = Retriever(replace(settings, rag_retrieval_mode="default"))
    monkeypatch.setattr(retriever, "_hybrid_search", lambda *args: pytest.fail("Unexpected dense search"))
    bundle = retriever.search(inventory["question"])
    assert {result.vulnerability_id for result in bundle.results} == {shared, first_only}
    assert retriever.search(absent["question"]).version_matches[0].status == MatchStatus.UNKNOWN
    assert retriever.search("Demo SSH 9.7 có những CVE nào?").results == []

    original_chunks = (settings.processed_data_dir / chunks_path).read_bytes()
    monkeypatch.setenv("CHUNK_SECTIONS", "applicability")
    monkeypatch.setenv("CHUNK_MAX_CHARS", "80")
    monkeypatch.setenv("CHUNK_OVERLAP_CHARS", "10")
    monkeypatch.setattr(process_cli, "get_settings", lambda: replace(settings, raw_data_dir=tmp_path / "missing-raw"))
    monkeypatch.setattr("sys.argv", [
        "data_pipeline.process", "--rechunk", "--chunk-sections", "overview",
        "--chunk-max-chars", "0", "--chunk-overlap-chars", "0",
    ])

    assert process_cli.main() == 0
    rebuilt_manifest = process_cli.load_processed_manifest(settings)
    assert rebuilt_manifest["chunking"] == {"sections": ["overview"], "max_chars": None, "overlap_chars": None}
    rebuilt, = rebuilt_manifest["products"]
    assert rebuilt["input_runs"] == processed["input_runs"]
    assert rebuilt["structured_sha256"] == processed["structured_sha256"]
    assert rebuilt["chunk_count"] == 2 < processed["chunk_count"]
    assert rebuilt["chunks_path"] != processed["chunks_path"]
    assert (settings.processed_data_dir / chunks_path).read_bytes() == original_chunks
    rebuilt_chunks = process_cli.resolve_processed_artifact(settings, rebuilt, "chunks").read_text(encoding="utf-8")
    assert [json.loads(line)["section"] for line in rebuilt_chunks.splitlines()] == ["overview", "overview"]


def test_nvd_references_are_metadata_not_ingested_advisories(tmp_path: Path) -> None:
    url = "https://vendor.example/advisory"
    record = NVDAdapter(make_settings(tmp_path), profile())._normalize({
        "id": "CVE-2024-0001", "references": [
            {"url": url, "tags": ["Vendor Advisory"]}, {"url": url, "tags": ["Patch"]},
            {"url": "javascript:alert(1)"}, {"url": "https://[broken"}, {"url": "https://user@host"},
        ],
    })
    assert record.nvd_query_versions == ()
    assert [(ref.url, ref.tags) for ref in record.nvd_references] == [(url, ("Patch", "Vendor Advisory"))]
    assert len(record.sources) == 1 and record.sources[0].authority == "nvd"
    assert all(url not in chunk.text for chunk in create_chunks(record))


def test_evaluation_rejects_truncated_version_crawl(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    product = profile().model_copy(update={
        "versions": (VersionTarget(version="7.2.7", cpe="cpe:2.3:o:fortinet:fortios:7.2.7:*:*:*:*:*:*:*"),),
    })
    adapter = NVDAdapter(make_settings(tmp_path), product)
    session = FakeSession([FakeResponse({"totalResults": 2, "vulnerabilities": [vulnerability("CVE-2024-0001")]})])
    monkeypatch.setattr(adapter, "_create_session", lambda: session)

    run_dir = adapter.crawl(CrawlOptions(limit=1))

    with pytest.raises(ValueError, match="--limit"):
        build_questions.build_raw_questions(adapter, run_dir, {})


@pytest.mark.parametrize("combined", [True, False])
def test_one_release_uses_the_same_target_for_crawl_and_process(tmp_path, monkeypatch, combined):
    settings = make_settings(tmp_path)
    for module in (crawl, process_cli, prepare):
        monkeypatch.setattr(module, "get_settings", lambda: settings)
    session = FakeSession([FakeResponse({"totalResults": 1, "vulnerabilities": [
        vulnerability("CVE-2024-0001", descriptions=[{"lang": "en", "value": "Example advisory"}])
    ]})])
    monkeypatch.setattr(NVDAdapter, "_create_session", lambda self: session)
    target = ["--product", "openssh", "9.7p1"]
    if combined:
        monkeypatch.setattr("sys.argv", ["prepare", *target, "--skip-index"])
        assert prepare.main() == 0
    else:
        for module in (crawl, process_cli):
            monkeypatch.setattr("sys.argv", [module.__name__, *target])
            assert module.main() == 0
    assert len(session.calls) == 1
    assert session.calls[0]["params"]["cpeName"] == "cpe:2.3:a:openbsd:openssh:9.7:p1:*:*:*:*:*:*"
    path, = process_cli.processed_snapshot_paths(settings)["structured"]
    assert json.loads(path.read_bytes())["nvd_query_versions"] == ["9.7p1"]
    product, = process_cli.load_processed_manifest(settings)["products"]
    assert product["query_versions"] == ["9.7p1"]
    assert "openssh [9.7p1]" in process_cli.format_product_summary(product)

    # A product-wide profile must not silently accept the one-release snapshot.
    wide = get_product_catalog().by_id("openssh").model_copy(update={"versions": ()})
    with pytest.raises(ValueError, match="version-specific"):
        process_cli.process_data([wide], settings=settings)


def test_productlist_overrides_configured_catalog(monkeypatch, tmp_path):
    settings = make_settings(tmp_path)
    monkeypatch.setattr(crawl, "get_settings", lambda: settings)
    path = Path("src/config/products.json")
    selected = []

    def capture(profile, output, limit, settings):
        assert settings.product_config_file == path.resolve()
        selected.append(profile.product_id)
        return {}

    monkeypatch.setattr(crawl, "crawl_product", capture)
    monkeypatch.setattr("sys.argv", ["crawl", "--productlist", str(path)])
    assert crawl.main() == 0
    assert selected == ["openssh", "bind", "nginx", "openvpn", "fortios", "routeros"]


def test_catalog_output_is_a_raw_root_readable_by_process(tmp_path, monkeypatch):
    settings = make_settings(tmp_path)
    for module in (crawl, process_cli):
        monkeypatch.setattr(module, "get_settings", lambda: settings)
    catalog = tmp_path / "products.json"
    profiles = tuple(p.model_copy(update={"versions": ()}) for p in get_product_catalog().products[:2])
    catalog.write_text(ProductCatalog(products=profiles).model_dump_json(), encoding="utf-8")
    session = FakeSession([
        FakeResponse({"totalResults": 1, "vulnerabilities": [vulnerability("CVE-2024-0001")]})
        for _ in profiles
    ])
    monkeypatch.setattr(NVDAdapter, "_create_session", lambda self: session)
    data = tmp_path / "demo"
    selection = ["--productlist", str(catalog)]
    monkeypatch.setattr("sys.argv", ["crawl", *selection, "--output", str(data / "raw")])
    assert crawl.main() == 0
    monkeypatch.setattr("sys.argv", ["process", *selection, "--data-dir", str(data), "--normalize-only"])
    assert process_cli.main() == 0
    manifest = json.loads((data / "processed/normalized-manifest.json").read_bytes())
    assert [p["product_id"] for p in manifest["products"]] == ["openssh", "bind"]
    for product in manifest["products"]:
        assert product["query_versions"] == []
        assert "[no version filter]" in process_cli.format_product_summary(product)
        run = data / "raw" / product["product_id"] / "nvd" / product["input_runs"]["nvd"]
        assert json.loads((run / "manifest.json").read_bytes())["downloaded"] == product["record_count"] == 1


def test_new_version_preserves_cpe_fields_and_cached_catalog():
    catalog = get_product_catalog()
    ssh = catalog.by_id("openssh")
    assert ssh.for_version("10.2p1").versions[0].cpe.split(":")[5:7] == ["10.2", "p1"]
    assert "10.2p1" not in {target.version for target in ssh.versions}
    vpn = catalog.by_id("openvpn").for_version("2.6.18")
    assert vpn.versions[0].cpe == "cpe:2.3:a:openvpn:openvpn:2.6.18:*:*:*:community:*:*:*"


@pytest.mark.parametrize("args", [
    ["--product", "openssh", "latest"],
    ["--product", "openssh", "9.7p1", "9.8p1"],
    ["--productlist", "missing.json"],
    ["--product", "openssh", "--productlist", "products.json"],
])
def test_bad_selection_stops_before_crawl(monkeypatch, args):
    monkeypatch.setattr("sys.argv", ["crawl", *args])
    monkeypatch.setattr(crawl, "crawl_product", lambda *args: pytest.fail("unexpected request"))
    with pytest.raises(SystemExit) as exc:
        crawl.main()
    assert exc.value.code == 2


def test_catalog_pipeline_processes_all_six_products(tmp_path, monkeypatch):
    settings = replace(make_settings(tmp_path), artifacts_dir=tmp_path / "artifacts")
    session = FakeSession([
        FakeResponse({"totalResults": 1, "vulnerabilities": [vulnerability(
            f"CVE-2024-{1000+i}", descriptions=[{"lang": "en", "value": "Example advisory."}]
        )]})
        for i in range(20)
    ])
    monkeypatch.setattr(NVDAdapter, "_create_session", lambda self: session)
    monkeypatch.setattr(prepare, "get_settings", lambda: settings)
    monkeypatch.setattr("sys.argv", ["prepare", "--productlist", "src/config/products.json", "--skip-index"])
    assert prepare.main() == 0
    products = process_cli.load_processed_manifest(settings)["products"]
    assert {p["product_id"]: p["record_count"] for p in products} == {
        "openssh": 5, "openvpn": 5, "fortios": 6, "bind": 1, "nginx": 2, "routeros": 1,
    }
    assert all(p["chunk_count"] >= p["record_count"] for p in products)
    assert sum("cpeName" in call["params"] for call in session.calls) == 16
    assert sum("virtualMatchString" in call["params"] for call in session.calls) == 4
    monkeypatch.setattr(build_questions, "get_settings", lambda: settings)
    monkeypatch.setattr("sys.argv", ["build_questions", "--from-processed"])
    assert build_questions.main() == 0
    rows = load_questions(settings.evaluation_questions_file)
    assert {row["product_id"] for row in rows} == {p["product_id"] for p in products}
    assert sum(row["question_type"] == "version_inventory" for row in rows) == 16


def test_exact_nginx_unions_aliases_and_builds_one_inventory_question(tmp_path, monkeypatch):
    nginx = get_product_catalog().by_id("nginx").for_version("1.24.0")
    adapter = NVDAdapter(make_settings(tmp_path), nginx)
    shared, alias_only = "CVE-2024-0001", "CVE-2024-0002"
    session = FakeSession([
        FakeResponse({"totalResults": 1, "vulnerabilities": [vulnerability(shared)]}),
        FakeResponse({"totalResults": 2, "vulnerabilities": [vulnerability(shared), vulnerability(alias_only)]}),
    ])
    monkeypatch.setattr(adapter, "_create_session", lambda: session)
    run = adapter.crawl(CrawlOptions(limit=2))
    assert json.loads((run / "manifest.json").read_bytes())["status"] == "completed"
    assert [call["params"]["cpeName"].split(":")[4:6] for call in session.calls] == [
        ["nginx", "1.24.0"], ["nginx_open_source", "1.24.0"],
    ]
    output = tmp_path / "records.jsonl"
    assert adapter.process(run, output) == 2
    assert all(json.loads(line)["nvd_query_versions"] == ["1.24.0"] for line in output.read_bytes().splitlines())
    rows = build_questions.build_raw_questions(adapter, run, {})
    inventory, = [row for row in rows if row["question_type"] == "version_inventory"]
    assert inventory["expected_cves"] == [shared, alias_only]

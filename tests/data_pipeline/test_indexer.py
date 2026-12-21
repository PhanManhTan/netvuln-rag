import json
from dataclasses import replace
from pathlib import Path

import pytest
from qdrant_client import models

from config.settings import Settings
from data_pipeline import index as indexer
from data_pipeline.schemas import TextChunk


class FakeClient:
    def __init__(self) -> None:
        self.points = []
        self.closed = False

    def close(self):
        self.closed = True

    def collection_exists(self, name):
        return False

    def create_collection(self, **kwargs):
        return None

    def create_payload_index(self, **kwargs):
        return None

    def upsert(self, collection_name, points, wait):
        self.points.extend(points)


@pytest.mark.parametrize("provider", ["local", "qdrant_cloud"])
def test_indexer_uses_prebuilt_source_attributed_chunks(tmp_path: Path, monkeypatch, provider: str) -> None:
    chunk = TextChunk(
        chunk_id="a" * 64,
        record_id="fortios:CVE-2024-12345",
        vulnerability_id="CVE-2024-12345",
        product_id="fortios",
        vendor="fortinet",
        product="fortios",
        section="applicability",
        branch="7.2",
        text="affected evidence",
        source_id="FG-IR-test",
        source_url="https://fortiguard.fortinet.com/psirt/FG-IR-test",
        content_hash="b" * 64,
    )
    path = tmp_path / "fortios" / "chunks.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(chunk.model_dump(mode="json")) + "\n", encoding="utf-8")
    client = FakeClient()

    def encode_locally(texts, settings):
        assert provider == "local"
        assert texts == ["passage: " + chunk.text]
        return [[1.0, 0.0]], 2

    monkeypatch.setattr(indexer, "_encode_local", encode_locally)
    monkeypatch.setattr(indexer, "connect_qdrant", lambda settings: client)
    settings = Settings(
        embedding_provider=provider,
        embedding_model="intfloat/multilingual-e5-small",
        embedding_dimensions=384,
        embedding_document_prefix="passage: ",
    )

    count = indexer.build_index(tmp_path, settings, recreate=True)

    assert count == 1
    assert client.closed
    assert str(client.points[0].id) == "6560f561-ee64-568d-885d-49558d898bd4"
    assert client.points[0].payload["product_id"] == "fortios"
    assert client.points[0].payload["source_id"] == "FG-IR-test"
    if provider == "qdrant_cloud":
        assert client.points[0].vector == models.Document(
            text="passage: affected evidence", model=settings.embedding_model,
        )
    else:
        assert client.points[0].vector == [1.0, 0.0]

    bundle = tmp_path / "index-input.json"
    other_provider = "qdrant_cloud" if provider == "local" else "local"
    monkeypatch.setattr(indexer, "get_settings", lambda: replace(
        settings, qdrant_url="http://localhost:6334", qdrant_collection="env-collection", embedding_provider=other_provider,
        embedding_model="fallback-model", embedding_dimensions=None,
    ))
    monkeypatch.setenv("EMBEDDING_DIMENSIONS", "invalid-env-value")
    monkeypatch.setattr(indexer, "connect_qdrant", lambda _: pytest.fail("Preparing input must not open Qdrant"))
    embedding_args = [
        "--embedding-provider", provider, "--embedding-model", settings.embedding_model,
        "--embedding-dimensions", str(settings.embedding_dimensions),
    ]
    monkeypatch.setattr("sys.argv", [
        "data_pipeline.index", "--stage", "prepare", "--input", str(path), "--bundle", str(bundle), *embedding_args,
    ])
    assert indexer.main() == 0

    prepared = indexer.IndexInput.model_validate_json(bundle.read_text(encoding="utf-8"))
    with pytest.raises(ValueError, match="EMBEDDING_MODEL"):
        indexer.push_index_input(prepared, replace(settings, embedding_model="another-model"))

    uploaded = FakeClient()

    def connect_to_selected_qdrant(settings):
        assert settings.qdrant_url == "http://127.0.0.1:6333"
        assert settings.qdrant_collection == "cli-collection"
        return uploaded

    monkeypatch.setattr(indexer, "connect_qdrant", connect_to_selected_qdrant)
    monkeypatch.setattr(indexer, "_encode_local", lambda *args: pytest.fail("Push must reuse the saved input"))
    monkeypatch.setattr(indexer, "prepare_index_input", lambda *args: pytest.fail("Push must not read chunks"))
    monkeypatch.setattr("sys.argv", [
        "data_pipeline.index", "--stage", "push", "--bundle", str(bundle),
        "--qdrant-url", "http://127.0.0.1:6333", "--qdrant-collection", "cli-collection", *embedding_args,
    ])
    assert indexer.main() == 0
    assert uploaded.closed
    assert [point.model_dump(mode="json") for point in uploaded.points] == [
        point.model_dump(mode="json") for point in client.points
    ]


def test_implicit_prepare_refuses_existing_collection(monkeypatch) -> None:
    client = FakeClient()
    monkeypatch.setattr(client, "collection_exists", lambda name: True)

    with pytest.raises(ValueError, match="--recreate-index"):
        indexer._prepare_collection(client, Settings(), 2, recreate=False, require_new_collection=True)

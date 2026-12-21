"""The dataset installer can be tested without Hub access or an existing dataset."""

import hashlib
from zipfile import ZipFile

import pytest

from scripts import fetch_data


@pytest.fixture
def archive(tmp_path, monkeypatch):
    bundle = tmp_path / "fixture.zip"
    with ZipFile(bundle, "w") as snapshot:
        snapshot.writestr("data/example/one.json", "{}")
        snapshot.writestr("evaluation/datasets/two.jsonl", "[]")
    monkeypatch.setattr(fetch_data, "SNAPSHOT_SHA256", hashlib.sha256(bundle.read_bytes()).hexdigest())
    return bundle


def test_restore_is_idempotent_and_check_never_installs(archive, tmp_path):
    root = tmp_path / "checkout"
    with pytest.raises(ValueError, match="missing"):
        fetch_data.restore(archive, root, check=True)
    assert not root.exists()
    assert fetch_data.restore(archive, root) == 2
    assert fetch_data.restore(archive, root) == fetch_data.restore(archive, root, check=True) == 0


def test_conflict_aborts_before_any_file_is_installed(archive, tmp_path):
    existing = tmp_path / "evaluation/datasets/two.jsonl"
    existing.parent.mkdir(parents=True)
    existing.write_text("local edit")
    with pytest.raises(ValueError, match="Local files differ"):
        fetch_data.restore(archive, tmp_path)
    assert existing.read_text() == "local edit"
    assert not (tmp_path / "data").exists()


def test_rejects_an_unexpected_archive(archive, tmp_path):
    archive.write_bytes(b"corrupt")
    with pytest.raises(ValueError, match="checksum"):
        fetch_data.restore(archive, tmp_path)
    assert not (tmp_path / "data").exists()


@pytest.mark.parametrize("name", ["data/../secret", "data/c:/test", r"data/..\other", ".env", "/etc/foo"])
def test_rejects_paths_outside_data_roots(tmp_path, name):
    with pytest.raises(ValueError):
        fetch_data.destination(tmp_path, name)

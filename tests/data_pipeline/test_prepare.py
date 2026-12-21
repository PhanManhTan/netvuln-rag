import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from config.settings import Settings
from data_pipeline import prepare


@pytest.mark.parametrize(("statuses", "expected"), [([0, 0], 0), ([2], 2), ([0, 1], 1)])
def test_prepare_with_evaluation_propagates_status(monkeypatch, tmp_path, statuses, expected):
    settings = Settings()
    monkeypatch.setattr(prepare, "get_settings", lambda: settings)
    monkeypatch.setattr(prepare, "check_new_collection", Mock())
    monkeypatch.setattr(prepare, "crawl_product", Mock(return_value={settings.data_source: settings.raw_data_dir / "pinned"}))
    monkeypatch.setattr(prepare, "process_data", Mock(return_value=[{"product_id": "openssh", "record_count": 1, "chunk_count": 1}]))
    index = Mock(return_value=1)
    monkeypatch.setattr(prepare, "build_index", index)
    runner = Mock(side_effect=[SimpleNamespace(returncode=status) for status in statuses])
    monkeypatch.setattr(prepare.subprocess, "run", runner)
    data_dir = tmp_path / "chosen data"
    artifacts_dir = tmp_path / "chosen results"
    storage_args = ["--data-dir", str(data_dir), "--artifacts-dir", str(artifacts_dir)]
    qdrant_args = ["--qdrant-url", "http://127.0.0.1:6333", "--qdrant-collection", "openssh-test"]
    monkeypatch.setattr(sys, "argv", [
        "prepare", "--product", "openssh", "--evaluate", "--eval-limit", "5", *storage_args, *qdrant_args,
    ])

    assert prepare.main() == expected
    index.assert_called_once()
    assert index.call_args.args[0] == data_dir / "processed" / "chunks"
    assert index.call_args.args[1].qdrant_url == "http://127.0.0.1:6333"
    assert index.call_args.args[1].qdrant_collection == "openssh-test"
    commands = [
        call([sys.executable, "-m", "evaluation.build", "--from-processed", *storage_args], check=False),
        call([
            sys.executable, "-m", "evaluation.run", "--modes", "llm_only", "llm_raw", "llm_bm25", "rag",
            *storage_args, *qdrant_args, "--limit", "5",
        ], check=False),
    ]
    assert runner.call_args_list == commands[:len(statuses)]

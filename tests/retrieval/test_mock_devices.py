import json
import sys
from pathlib import Path

import pytest

from collector.mock_inventory import build_mock_inventory, parse_mock_device
from config.settings import Settings
from rag.generation import cli
from rag.inventory import read_inventory

EXAMPLE = Path(__file__).resolve().parents[2] / "collector" / "mock_inventory.example.json"


def test_typed_device_becomes_a_running_service():
    inventory = build_mock_inventory([parse_mock_device("web=nginx:1.24.0"), parse_mock_device("SSH=openssh:9.7p1")])
    services = {item.device_id: item.software[0] for item in inventory.snapshots}
    assert (services["WEB"].product_id, services["WEB"].version) == ("nginx", "1.24.0")
    assert services["SSH"].component == "sshd"


@pytest.mark.parametrize("text", ["WEB", "WEB=nginx", "WEB=nginx:", "=nginx:1.0", "MY WEB=nginx:1.0"])
def test_malformed_device_is_rejected(text):
    with pytest.raises(ValueError, match="NAME=PRODUCT:VERSION"):
        parse_mock_device(text)


def test_snapshot_setting_accepts_the_example_device_list():
    inventory = read_inventory(Settings(collector_url="", collector_snapshot_file=EXAMPLE))
    assert [item.device_id for item in inventory.devices] == ["SSH-A"]


@pytest.mark.parametrize("arguments", [["--device", "WEB=nginx:1.24.0"], ["--inventory", "saved.json"]])
def test_cli_uses_the_given_devices_at_their_own_time(arguments, tmp_path, monkeypatch):
    saved = build_mock_inventory([parse_mock_device("WEB=nginx:1.24.0")]).model_dump(mode="json")
    saved["snapshots"][0]["collected_at"] = "2020-01-01T00:00:00Z"
    (tmp_path / "saved.json").write_text(json.dumps(saved), encoding="utf-8")
    created = {}

    class FakeRAG:
        def __init__(self, settings, **options):
            created.update(options)

        def ask(self, *args, **options):
            return {"status": "answered", "answer": ""}

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "RAG", FakeRAG)
    monkeypatch.setattr(sys, "argv", ["pipeline", "--text", "Which published CVEs affect WEB?", *arguments])
    assert cli.main() == 0
    inventory = created["frozen_inventory"]
    assert inventory.devices[0].device_id == "WEB"
    assert created["inventory_reference_time"] == inventory.snapshots[0].collected_at

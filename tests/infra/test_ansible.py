import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from collector.control import inventory, run_fleet
from infra.aws.catalog import load_manifest, target_by_id
from infra.aws.bootstrap import build_required


def test_ansible_uses_registered_private_addresses_and_pinned_host_trust():
    manifest = load_manifest()
    group = inventory(manifest, "/private/control-key", "/private/known_hosts", "/runs/test")["all"]["children"]["netvuln_targets"]
    assert {identity: row["ansible_host"] for identity, row in group["hosts"].items()} == {row["device_id"]: row["ip"] for row in manifest["targets"]}
    assert group["vars"]["ansible_user"] == "netvulnadmin"
    assert "StrictHostKeyChecking=yes" in group["vars"]["ansible_ssh_common_args"]
    assert "UserKnownHostsFile=/private/known_hosts" in group["vars"]["ansible_ssh_common_args"]
    assert "nftables" in group["vars"]["netvuln_build_packages"]


def test_selected_replacement_is_sent_to_the_same_host(tmp_path, monkeypatch):
    desired = load_manifest()
    web = target_by_id(desired, "WEB")
    web.update(product_id="apache", version="2.4.49")
    profile = tmp_path / "desired.json"
    profile.write_text(json.dumps(desired))

    def run_playbook(args, **kwargs):
        group = json.loads(Path(args[2]).read_text())["all"]["children"]["netvuln_targets"]
        staged = json.loads(Path(group["vars"]["netvuln_manifest_path"]).read_text())
        assert target_by_id(staged, "WEB") == web
        assert group["hosts"]["WEB"]["ansible_host"] == target_by_id(load_manifest(), "WEB")["ip"]
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr("collector.control.subprocess.run", run_playbook)
    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(
        client=lambda *_args, **_kwargs: SimpleNamespace(upload_file=lambda *_args, **_kwargs: None)
    ))
    report = run_fleet({"region": "us-east-1", "artifacts_bucket": "fixture", "artifacts_prefix": "runs"}, tmp_path / "run", profile)
    assert report["collector_snapshot"]["expected_devices"] == 5
    assert not report["complete"]


@pytest.mark.parametrize("condition, expected", [("unchanged", False), ("missing", True), ("source", True), ("binary", True), ("version", True)])
def test_repeated_install_skips_build_only_when_the_actual_binary_matches_the_lock(tmp_path, monkeypatch, condition, expected):
    target = {"product_id": "openssh", "version": "9.6p1"}
    if condition != "missing":
        (tmp_path / "build.json").write_text(json.dumps({"source_sha256": "a" * 64, "binary_sha256": "b" * 64}))
    def probe(*args):
        if condition == "version":
            raise ValueError("Binary version mismatch")
        return {"binary_sha256": ("c" if condition == "binary" else "b") * 64}
    monkeypatch.setattr("infra.aws.bootstrap.probe_binary", probe)
    assert build_required(target, tmp_path, ("c" if condition == "source" else "a") * 64) is expected

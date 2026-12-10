import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
from unittest.mock import patch

import pytest
import yaml

from infra.aws.catalog import ROOT, load_lock, load_manifest
from infra.aws import deploy
from infra.aws.deploy import ARTIFACT_BUCKET_TEMPLATE, deployment_plan
from infra.aws.sources import sha256
from infra.aws.package import TEMPLATE_NAME, deployment_files


def load_template():
    return yaml.safe_load((ROOT / TEMPLATE_NAME).read_text(encoding="utf-8"))


def test_single_fleet_reuses_hosts_for_pinned_versions(tmp_path):
    manifest = load_manifest()
    assert {row["device_id"] for row in manifest["targets"]} == {"ROUTER", "WEB", "DNS", "VPN", "CLIENT"}
    web = next(row for row in manifest["targets"] if row["device_id"] == "WEB")
    path = tmp_path / "desired.json"
    for product, version in (("nginx", "1.26.2"), ("apache", "2.4.49"), ("nginx", "1.24.0")):
        web.update(product_id=product, version=version)
        path.write_text(json.dumps(manifest))
        desired = load_manifest(path)
        assert web in desired["targets"]
        assert f"{product}-{version}" in load_lock(desired)["sources"]


def test_frr_version_probe_accepts_real_daemon_banner_and_rejects_wrong_version(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from infra.aws.build import binary_spec, probe_binary

    binary, _, _ = binary_spec("frr", tmp_path)
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"fixture ELF")
    monkeypatch.setattr("infra.aws.build.subprocess.run", lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="bgpd version 8.5.2\nCopyright", stderr=""))
    assert probe_binary("frr", "8.5.2", tmp_path)["version"] == "8.5.2"
    with pytest.raises(ValueError, match="mismatch"):
        probe_binary("frr", "9.0.1", tmp_path)


@pytest.mark.parametrize("mutation", ["missing", "duplicate_ip", "unknown_peer", "subnet", "source", "overlap"])
def test_invalid_inventory_fails_before_deployment(tmp_path, mutation):
    manifest = copy.deepcopy(load_manifest())
    if mutation == "missing":
        manifest["targets"].pop()
    elif mutation == "duplicate_ip":
        manifest["targets"][1]["ip"] = manifest["targets"][0]["ip"]
    elif mutation == "unknown_peer":
        manifest["targets"][0]["peer"] = "UNKNOWN-A"
    elif mutation == "subnet":
        manifest["targets"][0]["ip"] = "192.168.1.1"
    elif mutation == "source":
        manifest["sources"][0]["url"] = "http://example.com/source.tar.gz"
    elif mutation == "overlap":
        manifest["network"]["dmz_cidr"] = manifest["network"]["client_cidr"]
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        load_manifest(path)


def test_source_extraction_rejects_links_and_paths_escaping_build_directory(tmp_path):
    from infra.aws.build import extract_source

    for index, (name, link) in enumerate((("../../outside", None), ("root/link", "../../outside"))):
        cache = tmp_path / str(index)
        cache.mkdir()
        path = cache / "test.tar"
        with tarfile.open(path, "w") as archive:
            member = tarfile.TarInfo(name)
            if link:
                member.type, member.linkname = tarfile.SYMTYPE, link
                archive.addfile(member)
            else:
                member.size = 1
                archive.addfile(member, io.BytesIO(b"x"))
        with pytest.raises(ValueError, match="Unsafe"):
            extract_source({"source_id": "test", "archive_root": "root"}, {"sha256": sha256(path), "size_bytes": path.stat().st_size}, cache, tmp_path / "work")
    assert not (tmp_path / "outside").exists()


def test_single_template_waits_for_bootstrap_on_all_nodes():
    manifest = load_manifest()
    root = load_template()
    resources = root["Resources"]
    assert not any(node["Type"] == "AWS::CloudFormation::Stack" for node in resources.values())
    assert sum(node["Type"] == "AWS::EC2::Instance" for node in resources.values()) == len(manifest["targets"]) + 1
    signal = {"Count": 1, "Timeout": "PT120M"}
    assert resources["Management"]["CreationPolicy"]["ResourceSignal"] == signal
    for row in manifest["targets"]:
        logical = row["device_id"].title()
        node = resources[logical]
        tags = {tag["Key"]: tag["Value"] for tag in node["Properties"]["Tags"]}
        assert tags["NetVulnDevice"] == row["device_id"]
        assert node["CreationPolicy"]["ResourceSignal"] == signal
        assert "Management" in node["DependsOn"]
    for service in ("Dmz", "Infra", "Vpn"):
        for origin, destination in (("Client", service), (service, "Client")):
            route = resources[origin + "To" + destination]
            assert route["Properties"]["NetworkInterfaceId"] == {"Ref": "RouterEni"}
            assert route["Properties"]["DestinationCidrBlock"] == manifest["network"][destination.lower() + "_cidr"]
            assert route["DependsOn"] == "Router"
    assert resources["RouterEni"]["Properties"]["SourceDestCheck"] is False


def test_bootstrap_userdata_is_valid_shell_and_signals_its_own_resource():
    values = {"ArtifactsBucket": "example-artifacts", "ArtifactsPrefix": "netvuln/run-1", "BundleSha256": "a" * 64,
              "AWS::Region": "ap-southeast-1", "AWS::StackName": "netvuln-stack", "FleetId": "run-1"}
    bash = shutil.which("bash")
    if sys.platform == "win32" and (git := shutil.which("git")):
        git_bash = Path(git).resolve().parents[1] / "bin" / "bash.exe"
        if git_bash.is_file():
            bash = str(git_bash)
    if not bash:
        pytest.skip("Bash is required for the user data syntax check")
    for logical, node in load_template()["Resources"].items():
        if node["Type"] != "AWS::EC2::Instance":
            continue
        source = node["Properties"]["UserData"]["Fn::Base64"]["Fn::Sub"]
        rendered = re.sub(r"\$\{([^}]+)\}", lambda match: values[match.group(1)], source)
        subprocess.run([bash, "-n"], input=rendered.encode(), check=True)
        assert len(rendered.encode()) < 16384
        assert "sha256sum --check --strict" in rendered
        assert "install -d -m 0755 /opt/netvuln /opt/netvuln/repo" in rendered
        assert "python3 -m infra.aws.bootstrap --config /etc/netvuln/bootstrap.json" in rendered
        assert "--install-target" not in rendered
        assert "-m collector" not in rendered
        assert f'--logical-resource-id {logical} --unique-id {logical} --status "$status"' in rendered
        raw_config = rendered.split("<<'NETVULN_CONFIG'\n", 1)[1].split("\nNETVULN_CONFIG", 1)[0]
        config = json.loads(raw_config)
        tags = {tag["Key"]: tag["Value"] for tag in node["Properties"]["Tags"]}
        assert config["kind"] == tags["NetVulnRole"]
        assert config.get("device_id") == tags.get("NetVulnDevice")


def test_deployment_plan_verifies_artifacts_without_an_aws_sdk_or_credentials(tmp_path, monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "boto3", None)
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"fixture bundle")
    root = tmp_path / TEMPLATE_NAME
    root.write_text("{}")
    record = {"bundle_sha256": sha256(bundle), "template_sha256": sha256(root), "scope": "fixture", "pending": ["deployment"], "expected_targets": 5}
    (tmp_path / "package.json").write_text(json.dumps(record))
    plan = deployment_plan(tmp_path, "test-artifacts", "ap-southeast-1", "ami-0123456789abcdef0", "test-fleet")
    assert plan["expected_targets"] == 5
    assert plan["mode"] == "create_new_stack_only"
    root.write_text("changed")
    with pytest.raises(ValueError, match="template integrity"):
        deployment_plan(tmp_path, "test-artifacts", "ap-southeast-1", "ami-0123456789abcdef0", "test-fleet")
    bundle.write_bytes(b"changed")
    with pytest.raises(ValueError, match="integrity"):
        deployment_plan(tmp_path, "test-artifacts", "ap-southeast-1", "ami-0123456789abcdef0", "test-fleet")


@pytest.mark.parametrize(("server_region", "region_flags", "expected_region"), [
    (None, [], "ap-southeast-2"),
    ("ap-southeast-1", [], "ap-southeast-1"),
    ("ap-southeast-1", ["--region", "eu-west-1"], "eu-west-1"),
])
def test_launcher_loads_aws_dotenv_for_server_runs(tmp_path, monkeypatch, capsys, server_region, region_flags, expected_region):
    (tmp_path / ".env").write_text(
        "AWS_REGION=ap-southeast-2\nAWS_ACCESS_KEY_ID=fixture-access\n"
        "AWS_SECRET_ACCESS_KEY=fixture-secret\nAWS_SESSION_TOKEN=fixture-token\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(deploy, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["deploy", "--stack-name", "test-fleet", "--package", str(tmp_path), "--execute", *region_flags])
    monkeypatch.setattr(deploy, "deployment_plan", lambda _package, _bucket, region, *_args: {"region": region})
    captured = {}

    def record_aws_session(plan, _package):
        captured.update(region=plan["region"], access=os.environ["AWS_ACCESS_KEY_ID"],
                        secret=os.environ["AWS_SECRET_ACCESS_KEY"], token=os.environ["AWS_SESSION_TOKEN"])

    monkeypatch.setattr(deploy, "execute_plan", record_aws_session)
    server_env = {"AWS_SECRET_ACCESS_KEY": "server-secret"}
    if server_region:
        server_env["AWS_REGION"] = server_region
    with patch.dict(os.environ, server_env, clear=True):
        assert deploy.main() == 0
    assert captured == {"region": expected_region, "access": "fixture-access", "secret": "server-secret", "token": "fixture-token"}
    assert json.loads((tmp_path / "deployment-plan.json").read_text()) == {"region": expected_region}
    assert "fixture-" not in capsys.readouterr().out


def test_artifact_stack_is_private_and_retains_audit_evidence():
    bucket = ARTIFACT_BUCKET_TEMPLATE["Resources"]["Bucket"]
    assert bucket["DeletionPolicy"] == bucket["UpdateReplacePolicy"] == "Retain"
    assert all(bucket["Properties"]["PublicAccessBlockConfiguration"].values())
    assert bucket["Properties"]["BucketEncryption"]["ServerSideEncryptionConfiguration"]


def test_deployment_allowlist_excludes_pilot_gold_and_credentials(tmp_path):
    paths = ("infra/aws/experiment.json", "infra/aws/audit/pilot-results.json", "infra/aws/agent.json",
             "collector/private.json", "infra/ansible/site.yml", "collector/facts.py", ".env")
    for name in paths:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture")
    names = {name for _, name in deployment_files(tmp_path)}
    assert names == {"infra/aws/experiment.json", "infra/ansible/site.yml", "collector/facts.py"}

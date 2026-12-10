import json
from types import SimpleNamespace

import pytest
import yaml

from infra.aws.catalog import ROOT, load_manifest, target_by_id
from infra.aws.deploy import DEFAULT_MANAGEMENT_TYPE, DEFAULT_TARGET_TYPE
from infra.aws.network_policy import forwarding_delta, ingress_rules, isolation_cases, probe_isolation, router_evidence, router_rules, service_flows
from infra.aws.package import TEMPLATE_NAME


def permitted(rules, source_ip, protocol, port):
    return any(row["CidrIp"] == source_ip + "/32" and row["IpProtocol"] == protocol
               and row["FromPort"] <= port <= row["ToPort"] for row in rules)


def test_declared_services_and_management_work_but_forbidden_pairs_have_no_ingress():
    manifest = load_manifest()
    for target in manifest["targets"]:
        rules = ingress_rules(target, manifest)
        assert all(row["CidrIp"].endswith("/32") and row["IpProtocol"] in {"tcp", "udp"} for row in rules)
        assert permitted(rules, manifest["network"]["collector_ip"], "tcp", 22)
        for case in isolation_cases(target, manifest):
            destination = target_by_id(manifest, case["destination"])
            assert not permitted(ingress_rules(destination, manifest), target["ip"], "tcp", case["port"])
    for flow in service_flows(manifest):
        target = target_by_id(manifest, flow["destination"])
        assert permitted(ingress_rules(target, manifest), flow["source_ip"], flow["protocol"], flow["port"])
        if flow["router"]:
            router = target_by_id(manifest, flow["router"])
            rules = ingress_rules(router, manifest)
            assert permitted(rules, flow["source_ip"], flow["protocol"], flow["port"])
            assert permitted(rules, flow["destination_ip"], flow["protocol"], 40000)


def test_template_uses_individual_groups_and_agentless_control_ami():
    manifest = load_manifest()
    root = yaml.safe_load((ROOT / TEMPLATE_NAME).read_text(encoding="utf-8"))
    resources = root["Resources"]
    assert resources["Vpc"]["Properties"]["CidrBlock"] == manifest["network"]["vpc_cidr"]
    assert resources["ManagementGroup"]["Properties"]["SecurityGroupIngress"] == [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"},
    ]
    assert resources["ManagementSubnet"]["Properties"]["MapPublicIpOnLaunch"] is False
    assert root["Parameters"]["TargetInstanceType"]["Default"] == DEFAULT_TARGET_TYPE
    assert root["Parameters"]["ManagementInstanceType"]["Default"] == DEFAULT_MANAGEMENT_TYPE
    assert "TargetGroup" not in resources
    assert "ControlAmiId" in root["Parameters"]
    assert resources["Management"]["Properties"]["ImageId"] == {"Ref": "ControlAmiId"}
    assert resources["Management"]["Properties"]["PrivateIpAddress"] == manifest["network"]["collector_ip"]
    assert "ManagementDefaultRoute" in resources["Management"]["DependsOn"]
    assert not any(row["Type"] == "AWS::SSM::Association" for row in resources.values())
    assert not any(row["Type"] == "AWS::SecretsManager::Secret" for row in resources.values())
    for target in manifest["targets"]:
        logical = target["device_id"].title()
        subnet = "".join(part.title() for part in target["subnet"].split("_"))
        assert resources[subnet + "Subnet"]["Properties"]["CidrBlock"] == manifest["network"][target["subnet"] + "_cidr"]
        assert resources[subnet + "DefaultRoute"]["Properties"]["NatGatewayId"] == {"Ref": "Nat"}
        node = resources[logical]
        assert {"Management", subnet + "Association", subnet + "DefaultRoute"} <= set(node["DependsOn"])
        group = {"Ref": logical + "Group"}
        assert resources[logical + "Group"]["Properties"]["SecurityGroupIngress"] == ingress_rules(target, manifest)
        if target["product_id"] == "frr":
            eni = logical + "Eni"
            assert node["Properties"]["NetworkInterfaces"] == [{"DeviceIndex": "0", "NetworkInterfaceId": {"Ref": eni}}]
            assert resources[eni]["Properties"]["GroupSet"] == [group]
            node = resources[eni]
        else:
            assert node["Properties"]["SecurityGroupIds"] == [group]
        assert node["Properties"]["PrivateIpAddress"] == target["ip"]
        assert node["Properties"]["SubnetId"] == {"Ref": subnet + "Subnet"}


def test_router_default_denies_and_only_forwards_its_registered_flows():
    manifest = load_manifest()
    rules = router_rules(target_by_id(manifest, "ROUTER"), manifest)
    assert "policy drop" in rules
    assert "ct state established,related counter accept" in rules
    for flow in service_flows(manifest):
        assert f'comment "{flow["id"]}"' in rules


@pytest.mark.parametrize("error, passed", [(TimeoutError(), True), (ConnectionRefusedError(), False), (OSError("unreachable"), False)])
def test_negative_probe_requires_filtering_not_a_dead_listener(monkeypatch, error, passed):
    manifest = load_manifest()
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr("infra.aws.network_policy.socket.create_connection", fail)
    rows = probe_isolation(target_by_id(manifest, "CLIENT"), manifest)
    assert rows and all(row["passed"] is passed for row in rows)


@pytest.mark.parametrize("packets,status", [(0, "failed"), (1, "passed")])
def test_router_evidence_requires_packets_for_the_expected_client_flow(monkeypatch, packets, status):
    manifest = load_manifest()
    raw = {"nftables": [{"rule": {"comment": "client-web", "expr": [{"counter": {"packets": packets, "bytes": 60}}]}}]}
    monkeypatch.setattr("infra.aws.network_policy.subprocess.run", lambda *args, **kwargs: SimpleNamespace(stdout=json.dumps(raw)))
    assert router_evidence(target_by_id(manifest, "ROUTER"), manifest)["status"] == status


@pytest.mark.parametrize("before,after,status", [(5, 5, "failed"), (5, 6, "passed"), (5, 1, "failed"), (None, 8, "failed")])
def test_old_or_reset_router_counters_do_not_prove_the_current_run_crossed_the_router(before, after, status):
    def row(packets):
        return {"device_id": "ROUTER", "counters": {"client-web": packets}}
    assert forwarding_delta("ROUTER", row(before), row(after))["status"] == status

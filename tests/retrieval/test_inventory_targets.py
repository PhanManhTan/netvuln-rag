"""Product, role, subnet and whole-network questions resolved against the AWS network inventory."""

import pytest

from config.products import get_product_catalog
from evaluation.inventory_routing import BATCHES, CLOCK, device, inventory
from rag.generation.scope import resolve_scope
from rag.inventory import observe_devices, role_hosts
from rag.retrieval.parser import parse_query

CATALOG = get_product_catalog()
LAB = inventory(BATCHES["lab"])


def route(question, inv=LAB, prediction=None):
    scope = resolve_scope(parse_query(question, catalog=CATALOG), prediction, inv, None)
    return scope.action, scope.device_id, scope.device_ids


@pytest.mark.parametrize(("question", "expected"), [
    ("Which published CVEs affect BIND?", ("device", "DNS", None)),
    ("Which vulnerabilities affect nginx?", ("device", "WEB", None)),
    ("Which advisories apply to OpenVPN?", ("fleet", None, ("CLIENT", "VPN"))),
    ("Máy chủ DNS có lỗ hổng nào?", ("device", "DNS", None)),
    ("What CVEs affect the VPN server?", ("device", "VPN", None)),
    ("Which vulnerabilities affect the client machine?", ("device", "CLIENT", None)),
    ("Which vulnerabilities affect the dmz subnet?", ("fleet", None, ("WEB",))),
    ("Which vulnerabilities affect WEB and DNS?", ("fleet", None, ("DNS", "WEB"))),
    ("Trong mạng của tôi có lỗ hổng nào?", ("fleet", None, None)),
    ("Which vulnerabilities affect nginx 1.26.0?", ("search", None, None)),
    ("Which vulnerabilities affect CLIENT?", ("device", "CLIENT", None)),
])
def test_inventory_names_the_targets(question, expected):
    assert route(question) == expected


@pytest.mark.parametrize("question", [
    "Explain how to install nginx.", "Scan my network for open ports.", "Show the topology of my network.",
    "List undisclosed vulnerabilities in nginx.", "What is the IP address of WEB?",
])
def test_requests_that_stop_even_with_an_inventory(question):
    assert route(question)[0] == "out_of_scope"
    assert route(question, prediction="multiple")[0] == "out_of_scope"


def test_without_inventory_the_earlier_decisions_hold():
    assert route("Which vulnerabilities affect nginx?", inv=None)[0] == "out_of_scope"
    assert route("Trong mạng của tôi có lỗ hổng nào?", inv=None)[0] == "clarify"


def test_roles_come_from_the_inventory_or_product_defaults():
    # Without a declared role, the product defaults in roles.json apply.
    plain = inventory([device("NS1", "bind", "9.18.19"), device("NS2", "dnsmasq", "2.90"),
                       device("SSH1", "openssh", "9.7p1"), device("SSH2", "openssh", "9.8p1")])
    assert role_hosts(plain, "the DNS servers") == (("NS1", "NS2"), {"bind", "dnsmasq"})
    # network.roles wins over every other source. "jump host" has no product default.
    next(s for s in plain.snapshots if s.device_id == "SSH1").network["roles"] = ["ssh", "jump host"]
    assert role_hosts(plain, "the jump host") == (("SSH1",), None)
    assert role_hosts(plain, "OpenSSH 9.8p1") == ((), None)
    assert route("Which vulnerabilities affect the jump host?", plain)[:2] == ("device", "SSH1")


def test_failed_observations_are_kept_per_device():
    degraded = inventory(BATCHES["degraded"])
    states = {o.device_id: o.status for o in observe_devices(degraded, 300, reference_time=CLOCK)}
    assert states["WEB"] == states["DNS"] == states["VPN"] == "incomplete"
    assert states["CLIENT"] == states["ROUTER"] == "ready"


def lab_inventory():
    """The network system as the Collector reports it: the manifest role sits in software evidence."""
    import json
    from pathlib import Path

    from collector.models import CollectorInventory

    manifest = json.loads((Path(__file__).resolve().parents[2] / "infra/aws/experiment.json").read_text())
    devices, snapshots = [], []
    for row in manifest["targets"]:
        sid = f"obs-{row['device_id'].lower()}"
        devices.append(dict(device_id=row["device_id"], product_id=row["product_id"], status="ready", snapshot_id=sid))
        snapshots.append(dict(device_id=row["device_id"], snapshot_id=sid, collected_at=CLOCK, boot_id="b",
                              management_ip=row["ip"], collection_status="collected", os={}, network={},
                              software=[dict(product_id=row["product_id"], component="x", version=row["version"],
                                             running=True, evidence={"deployment_role": row["role"]})]))
    return CollectorInventory(schema_version=1, devices=devices, snapshots=snapshots)


def test_manifest_roles_reach_routing():
    lab = lab_inventory()
    # dns_server -> dns, so "DNS server" names the DNS host without any mapping in the prompt.
    assert role_hosts(lab, "the DNS server") == (("DNS",), {"bind"})
    assert role_hosts(lab, "máy chủ web") == (("WEB",), {"nginx"})
    # CLIENT runs OpenVPN as a client: its declared role wins over the openvpn -> vpn default.
    assert role_hosts(lab, "the VPN server") == (("VPN",), {"openvpn"})
    assert route("Which vulnerabilities affect the VPN server?", lab)[:2] == ("device", "VPN")
    # A product question still covers every host running it.
    assert route("Which CVEs affect OpenVPN?", lab)[0] == "fleet"

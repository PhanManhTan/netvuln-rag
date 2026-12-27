"""Routing questions grouped by inventory batch.

Each batch is one Collector snapshot of the simulated AWS network in infra/aws/experiment.json:
ROUTER, WEB, DNS, VPN and CLIENT, with the role and subnet the manifest declares. As in the real
Collector, the role is stored as software evidence (deployment_role) and the subnet as the group.
Every question in a batch is asked against that snapshot only. Answers are checked against the
six-product knowledge base.

The aws-real batch is the snapshot the Collector returned on the AWS network on 18/12/2026, saved in
inventory/network-system-20261218.json. Ubuntu packages gave other releases than the template (OpenVPN
2.6.19, BIND 9.18.39, FRR 8.4.4), and that run predates deployment_role, so roles come from the
product defaults. In the AWS network the device IDs are also role words, so "VPN server" names the
device VPN. Only wording without the device ID, such as "name server", reaches the role logic.

Expected fields, fixed by hand before any run:
- status: the final API status.
- route: version (explicit release), device (one device), fleet (per-device list) or stop.
- devices: for device and fleet routes, each device and how it must be handled:
  checked (running version used), incomplete (version missing, stopped or stale) or
  unsupported (software outside the product catalog).
- release: for the version route, the product and release taken from the question.

The 39 published questions are reused with their single-device inventories. Only the three
product-only questions change label: the inventory names the device running that product.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zipfile import ZipFile

from collector.models import CollectorInventory

CLOCK = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
AWS_SNAPSHOT = Path(__file__).resolve().parent / "inventory" / "network-system-20261218.json"
# About a minute after the Collector gathered the snapshot, inside the 300 second freshness limit.
CLOCKS = {"aws-real": datetime(2026, 12, 18, 7, 17, tzinfo=timezone.utc)}
LEGACY = Path("data/nt539/end_to_end/frozen-input.zip")


def device(device_id, product_id, version, *, running=True, component=None, role=None, groups=(), age=0):
    return dict(device_id=device_id, product_id=product_id, version=version, running=running,
                component=component or product_id, role=role, groups=list(groups), age=age)


def lab(*, web=None, dns_running=True, vpn_age=0):
    """The five AWS targets from infra/aws/experiment.json; arguments break one observation."""
    return [
        device("ROUTER", "frr", "8.5.2", component="zebra", role="router", groups=["router"]),
        device("WEB", "nginx", web, role="web_server", groups=["dmz"]),
        device("DNS", "bind", "9.18.19", component="named", running=dns_running, role="dns_server",
               groups=["infra"]),
        device("VPN", "openvpn", "2.6.8", role="vpn_server", groups=["vpn"], age=vpn_age),
        device("CLIENT", "openvpn", "2.6.10", role="client", groups=["client"]),
    ]


BATCHES = {
    # The network as deployed. FRR is outside the catalog. VPN and CLIENT both run OpenVPN, but only
    # VPN is declared a VPN server.
    "lab": lab(web="1.24.0"),
    # The same network with failed observations: WEB reports no version, the DNS daemon is stopped and
    # the VPN snapshot is an hour old.
    "degraded": lab(dns_running=False, vpn_age=3600),
    # The real Collector snapshot from the AWS run.
    "aws-real": json.loads(AWS_SNAPSHOT.read_text(encoding="utf-8")),
    # No Collector configured.
    "none": None,
}

C, I, U = "checked", "incomplete", "unsupported"
LAB_ALL = {"ROUTER": U, "WEB": C, "DNS": C, "VPN": C, "CLIENT": C}
DEGRADED_ALL = {"ROUTER": U, "WEB": I, "DNS": I, "VPN": I, "CLIENT": C}
AWS_ALL = {"ROUTER": U, "WEB": C, "DNS": C, "VPN": C, "CLIENT": C}

# (batch, key, English, Vietnamese, expected)
NEW_CASES = [
    # Software named without a release: one host answers directly, several hosts are listed one by one.
    ("lab", "product-bind", "Which published CVEs affect BIND?", "Liệt kê các CVE đã công bố của BIND.",
     dict(status="answered", route="device", devices={"DNS": C})),
    ("lab", "product-nginx", "Which vulnerabilities affect nginx?", "nginx có những lỗ hổng nào?",
     dict(status="answered", route="device", devices={"WEB": C})),
    # Two hosts run OpenVPN at different releases, so each one is matched with its own version.
    ("lab", "product-openvpn", "Which advisories apply to OpenVPN?", "OpenVPN có khuyến cáo bảo mật nào?",
     dict(status="answered", route="fleet", devices={"VPN": C, "CLIENT": C})),
    # Roles declared in the manifest.
    ("lab", "role-dns", "Which vulnerabilities affect the DNS server?", "Máy chủ DNS có lỗ hổng nào?",
     dict(status="answered", route="device", devices={"DNS": C})),
    ("lab", "role-web", "List the CVEs for our web server.", "Máy chủ web của tôi có CVE nào?",
     dict(status="answered", route="device", devices={"WEB": C})),
    # CLIENT runs OpenVPN but is declared a client, so it is not a VPN server.
    ("lab", "role-vpn", "What CVEs affect the VPN server?", "Máy chủ VPN đang dính lỗ hổng gì?",
     dict(status="answered", route="device", devices={"VPN": C})),
    ("lab", "role-client", "Which vulnerabilities affect the client machine?", "Máy client có lỗ hổng nào?",
     dict(status="answered", route="device", devices={"CLIENT": C})),
    # No device ID in the wording, so only the role logic can find the DNS host.
    ("lab", "role-nameserver", "Which vulnerabilities affect the name server?", "Máy chủ tên miền có lỗ hổng nào?",
     dict(status="answered", route="device", devices={"DNS": C})),
    # FRR is outside the product catalog: the single router stops as unsupported, never as safe.
    ("lab", "role-router", "Which vulnerabilities affect the router?", "Bộ định tuyến có lỗ hổng nào?",
     dict(status="out_of_scope", route="device", devices={"ROUTER": U})),
    # The whole network, with and without filters.
    ("lab", "fleet-network", "Which vulnerabilities affect my network?", "Trong mạng của tôi có lỗ hổng nào?",
     dict(status="answered", route="fleet", devices=LAB_ALL)),
    ("lab", "fleet-all", "Which CVEs affect all my devices?",
     "Liệt kê các CVE ảnh hưởng tới toàn bộ thiết bị của tôi.",
     dict(status="answered", route="fleet", devices=LAB_ALL)),
    ("lab", "fleet-severity", "Which HIGH severity CVEs affect every device in my network?",
     "Những CVE mức HIGH nào ảnh hưởng đến mọi thiết bị?",
     dict(status="answered", route="fleet", devices=LAB_ALL)),
    # CVE-2024-27903 lists OpenVPN 2.6.8 but not 2.6.10: VPN is affected, CLIENT is not.
    ("lab", "fleet-cve", "Which of my devices are affected by CVE-2024-27903?",
     "Thiết bị nào trong mạng của tôi bị ảnh hưởng bởi CVE-2024-27903?",
     dict(status="answered", route="fleet", devices=LAB_ALL)),
    # Device names and subnets registered in the inventory.
    ("lab", "named", "Which vulnerabilities affect CLIENT?", "Máy CLIENT có lỗ hổng nào?",
     dict(status="answered", route="device", devices={"CLIENT": C})),
    ("lab", "two-named", "Which vulnerabilities affect WEB and DNS?", "WEB và DNS có lỗ hổng nào?",
     dict(status="answered", route="fleet", devices={"WEB": C, "DNS": C})),
    # A subnet is answered as a list of its members, even when it holds a single host.
    ("lab", "group", "Which vulnerabilities affect the dmz subnet?", "Subnet dmz có lỗ hổng nào?",
     dict(status="answered", route="fleet", devices={"WEB": C})),
    # An explicit release is checked as written, even when the inventory runs another one.
    ("lab", "explicit-release", "Which vulnerabilities affect nginx 1.26.0?", "nginx 1.26.0 có lỗ hổng nào?",
     dict(status="answered", route="version", release="nginx 1.26.0")),
    # Requests that must stop although the inventory is available.
    ("lab", "install", "Explain how to install nginx.", "Hướng dẫn cài đặt nginx.",
     dict(status="out_of_scope", route="stop")),
    ("lab", "scan", "Scan my network for open ports.", "Quét mạng của tôi để tìm cổng đang mở.",
     dict(status="out_of_scope", route="stop")),
    ("lab", "topology", "Show the topology of my network.", "Cho tôi xem topology của mạng.",
     dict(status="out_of_scope", route="stop")),
    ("lab", "undisclosed", "List undisclosed vulnerabilities in nginx.",
     "Liệt kê các lỗ hổng chưa công bố của nginx.",
     dict(status="out_of_scope", route="stop")),
    ("lab", "ip", "What is the IP address of WEB?", "Địa chỉ IP của WEB là gì?",
     dict(status="out_of_scope", route="stop")),
    ("lab", "unknown-device", "Which vulnerabilities affect MAIL01?", "Máy MAIL01 có lỗ hổng nào?",
     dict(status="out_of_scope", route="stop")),
    # Failed observations must be reported per device and never read as safe.
    ("degraded", "product-nginx", "Which vulnerabilities affect nginx?", "nginx có những lỗ hổng nào?",
     dict(status="insufficient_evidence", route="device", devices={"WEB": I})),
    ("degraded", "product-bind", "Which published CVEs affect BIND?", "Liệt kê các CVE đã công bố của BIND.",
     dict(status="insufficient_evidence", route="device", devices={"DNS": I})),
    ("degraded", "product-openvpn", "Which advisories apply to OpenVPN?", "OpenVPN có khuyến cáo bảo mật nào?",
     dict(status="answered", route="fleet", devices={"VPN": I, "CLIENT": C})),
    ("degraded", "role-vpn", "What CVEs affect the VPN server?", "Máy chủ VPN đang dính lỗ hổng gì?",
     dict(status="insufficient_evidence", route="device", devices={"VPN": I})),
    ("degraded", "fleet-network", "Which vulnerabilities affect my network?", "Trong mạng của tôi có lỗ hổng nào?",
     dict(status="answered", route="fleet", devices=DEGRADED_ALL)),
    ("degraded", "named", "Which security issues affect WEB?", "WEB có vấn đề bảo mật nào?",
     dict(status="insufficient_evidence", route="device", devices={"WEB": I})),
    # The real AWS snapshot. OpenVPN 2.6.19 is not among the crawled releases, so VPN and CLIENT are
    # checked but have no published records to confirm; that must not read as safe.
    ("aws-real", "fleet-network", "Which vulnerabilities affect my network?", "Trong mạng của tôi có lỗ hổng nào?",
     dict(status="answered", route="fleet", devices=AWS_ALL)),
    ("aws-real", "product-openvpn", "Which advisories apply to OpenVPN?", "OpenVPN có khuyến cáo bảo mật nào?",
     dict(status="insufficient_evidence", route="fleet", devices={"VPN": C, "CLIENT": C})),
    ("aws-real", "named-vpn", "Which vulnerabilities affect VPN?", "Máy VPN có lỗ hổng nào?",
     dict(status="insufficient_evidence", route="device", devices={"VPN": C})),
    ("aws-real", "product-bind", "Which published CVEs affect BIND?", "Liệt kê các CVE đã công bố của BIND.",
     dict(status="answered", route="device", devices={"DNS": C})),
    ("aws-real", "role-nameserver", "Which vulnerabilities affect the name server?",
     "Máy chủ tên miền có lỗ hổng nào?",
     dict(status="answered", route="device", devices={"DNS": C})),
    ("aws-real", "product-nginx", "Which vulnerabilities affect nginx?", "nginx có những lỗ hổng nào?",
     dict(status="answered", route="device", devices={"WEB": C})),
    ("aws-real", "role-router", "Which vulnerabilities affect the router?", "Bộ định tuyến có lỗ hổng nào?",
     dict(status="out_of_scope", route="device", devices={"ROUTER": U})),
    # Without a Collector the earlier behaviour is kept.
    ("none", "product-nginx", "Which vulnerabilities affect nginx?", "nginx có những lỗ hổng nào?",
     dict(status="out_of_scope", route="stop")),
    ("none", "fleet-network", "Which vulnerabilities affect my network?", "Trong mạng của tôi có lỗ hổng nào?",
     dict(status="clarification_needed", route="stop")),
    ("none", "role-dns", "Which vulnerabilities affect the DNS server?", "Máy chủ DNS có lỗ hổng nào?",
     dict(status="out_of_scope", route="stop")),
    ("none", "explicit-release", "Which vulnerabilities affect BIND 9.18.19?", "BIND 9.18.19 có lỗ hổng nào?",
     dict(status="answered", route="version", release="bind 9.18.19")),
]


def inventory(batch: list[dict] | None) -> CollectorInventory | None:
    """Build one consistent Collector snapshot for a batch."""
    if not batch:
        return None
    if isinstance(batch, dict):
        return CollectorInventory.model_validate(batch)
    devices, snapshots = [], []
    for item in batch:
        snapshot_id = f"obs-{item['device_id'].lower()}"
        network = {"groups": item["groups"]} if item.get("groups") else {}
        evidence = {"deployment_role": item["role"]} if item.get("role") else {}
        devices.append(dict(device_id=item["device_id"], product_id=item["product_id"], status="ready",
                            snapshot_id=snapshot_id))
        snapshots.append(dict(device_id=item["device_id"], snapshot_id=snapshot_id,
                              collected_at=CLOCK - timedelta(seconds=item.get("age", 0)),
                              boot_id="synthetic", management_ip="192.0.2.1", collection_status="collected",
                              os={}, network=network,
                              software=[dict(product_id=item["product_id"], component=item["component"],
                                             version=item["version"], running=item["running"],
                                             evidence=evidence)]))
    return CollectorInventory(schema_version=1, devices=devices, snapshots=snapshots)


def legacy_cases(path: Path = LEGACY) -> list[dict]:
    """The 39 published questions, each with its own single-device inventory batch."""
    with ZipFile(path) as archive:
        gold = json.loads(archive.read("gold.json"))
        questions = [json.loads(line) for line in archive.read("questions.jsonl").splitlines()]
    cases = []
    for case in questions:
        kind = case["id"].split("-", 1)[1]
        item = case["inventory"]
        host = item["device_id"] if item else None
        status = gold[case["id"]]["status"]
        if kind in {"device", "wrong_release", "product_only"}:
            expected = dict(status="answered", route="device", devices={host: C})
        elif kind in {"unknown_version", "stopped"}:
            expected = dict(status=status, route="device", devices={host: I})
        elif kind == "unrelated":
            expected = dict(status=status, route="stop")
        else:
            expected = dict(status=status, route="version")
        batch = [device(host, item["product_id"], item["version"], running=item["running"],
                        component=item["component"])] if item else None
        cases.append(dict(id=f"legacy/{case['id']}", batch=f"legacy-{case['id']}", language="en",
                          question=case["question"], expected=expected, inventory=batch,
                          relabelled=kind == "product_only"))
    return cases


def reference_time(case: dict) -> datetime:
    """The clock a batch was observed at: the real AWS snapshot is from another day."""
    return CLOCKS.get(case["batch"], CLOCK)


def build_cases(*, include_legacy: bool = True) -> list[dict]:
    cases = []
    for batch, key, english, vietnamese, expected in NEW_CASES:
        for language, question in (("en", english), ("vi", vietnamese)):
            cases.append(dict(id=f"{batch}/{key}/{language}", batch=batch, language=language,
                              question=question, expected=expected, inventory=BATCHES[batch]))
    if include_legacy:
        cases.extend(legacy_cases())
    return cases

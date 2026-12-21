"""Generate offline Collector fixtures for the supported AWS lab variants."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from collector.mock_inventory import build_mock_inventory
from infra.aws.catalog import DEVICE_ROLES, load_lock, load_manifest


COMPONENTS = {
    "apache": "httpd", "bind": "named", "dnsmasq": "dnsmasq", "frr": "zebra",
    "haproxy": "haproxy", "nginx": "nginx", "openssh": "sshd",
}


def scenarios(manifest, sources):
    defaults = manifest["targets"]
    yield "manifest-default", "", defaults
    for original in defaults:
        device = original["device_id"]
        for product in sorted(DEVICE_ROLES[device][3]):
            prefix = product + "-"
            for source_id in sorted(sources):
                if not source_id.startswith(prefix):
                    continue
                version = source_id.removeprefix(prefix)
                if (product, version) == (original["product_id"], original["version"]):
                    continue
                yield f"{device.lower()}-{source_id}", device, [
                    {**target, "product_id": product, "version": version} if target["device_id"] == device else target
                    for target in defaults
                ]


def observation(case_id, target, number, platform):
    device = target["device_id"]
    product = target["product_id"]
    component = COMPONENTS.get(product)
    if product == "openvpn":
        component = "openvpn-server" if device == "VPN" else "openvpn-client"
    return {
        "device_id": device,
        "boot_id": f"mock-{case_id}-{device.lower()}",
        "management_ip": f"192.0.2.{number}",
        "collection_status": "collected",
        "os": {"name": platform["distribution"], "version": platform["release"]},
        "network": {"aliases": [device.lower()], "role": target["role"], "subnet": target["subnet"], "origin": "mock"},
        "software": [{"product_id": product, "component": component, "version": target["version"], "running": True}],
        "limitations": ["Synthetic manifest fixture. No live observations, package revisions or scanner findings."],
    }


def build(output: Path) -> tuple[int, int]:
    manifest = load_manifest()
    lock = load_lock(manifest)["sources"]
    output.mkdir(parents=True, exist_ok=False)
    count = 0
    coverage = set()
    fields = ("scenario", "origin", "device_id", "product_id", "version", "component", "changed_from_default", "snapshot_file")
    with (output / "coverage.csv").open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for case_id, changed, targets in scenarios(manifest, lock):
            observations = [observation(case_id, row, number, manifest["platform"])
                            for number, row in enumerate(targets, start=11)]
            snapshot = build_mock_inventory(observations)
            filename = case_id + ".json"
            payload = {"origin": "mock", "scenario": case_id, "collector_snapshot": snapshot.model_dump(mode="json")}
            (output / filename).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            for row in snapshot.snapshots:
                software = row.software[0]
                coverage.add((row.device_id, software.product_id, software.version))
                writer.writerow({"scenario": case_id, "origin": "mock", "device_id": row.device_id,
                                 "product_id": software.product_id, "version": software.version,
                                 "component": software.component, "changed_from_default": row.device_id == changed,
                                 "snapshot_file": filename})
            count += 1
    return count, len(coverage)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    snapshots, variants = build(args.out)
    print(f"Generated {snapshots} mock snapshots covering {variants} device/product/version combinations in {args.out}")


if __name__ == "__main__":
    main()

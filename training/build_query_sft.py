"""Build an English CSV for question-to-retrieval routing with full Collector input."""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

from collector.models import CollectorInventory, DeviceSnapshot, SoftwareFacts, canonical_snapshot_bytes
from rag.query_routing import Filters, INSTRUCTION, SCOPE_PROMPT, QueryTarget, scope_payload


FIELDS = (
    "sample_id", "split", "scenario", "inventory_id", "inventory_source",
    "instruction", "input_question", "input_collector_snapshot", "output_json",
)
SPLITS = {"train": range(1, 16), "validation": range(16, 19), "test": range(19, 23)}
QUESTION_TEMPLATES = Path(__file__).with_name("query_routing_templates.json")

def encode(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def signature(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def freeze(snapshots: list[DeviceSnapshot], registry: dict[str, str], captured_at: datetime) -> dict:
    """Build the same response envelope as SnapshotStore.freeze for a dataset fixture."""
    by_id = {item.device_id: item for item in snapshots}
    devices, observations = [], []
    for name, product in sorted(registry.items()):
        snapshot = by_id.get(name)
        if snapshot is None:
            devices.append({"device_id": name, "product_id": product, "status": "missing",
                            "problems": ["No snapshot received"]})
            continue
        identity = sha256(canonical_snapshot_bytes(snapshot)).hexdigest()
        age = (captured_at - snapshot.collected_at).total_seconds()
        problems = []
        if age > 300:
            problems.append("Snapshot is stale")
        if snapshot.collection_status != "collected" or snapshot.errors:
            problems.append("Collection is incomplete")
        devices.append({"device_id": name, "product_id": product, "snapshot_id": identity,
                        "age_seconds": age, "status": "incomplete" if problems else "ready", "problems": problems})
        observations.append({"snapshot_id": identity, **snapshot.model_dump(mode="json")})
    ready = sum(row["status"] == "ready" for row in devices)
    return {"schema_version": 1, "captured_at": captured_at.isoformat(), "expected_devices": len(devices),
            "ready_devices": ready, "complete": ready == len(devices), "devices": devices, "snapshots": observations}


SOFTWARE = {
    "openssh": ("sshd", "/usr/sbin/sshd", ("9.6p1", "9.8p1", "9.9p2")),
    "frr": ("zebra", "/usr/lib/frr/zebra", ("8.4.4", "9.1.2", "10.2.1")),
    "nginx": ("nginx", "/usr/sbin/nginx", ("1.24.0", "1.26.3", "1.28.0")),
    "haproxy": ("haproxy", "/usr/sbin/haproxy", ("2.8.11", "3.0.11", "3.1.7")),
    "bind": ("named", "/usr/sbin/named", ("9.18.39", "9.18.41", "9.20.9")),
    "openvpn": ("openvpn", "/usr/sbin/openvpn", ("2.6.14", "2.6.17", "2.6.19")),
}


def make_inventory(index: int) -> tuple[dict, dict]:
    prefix = ("NORTH", "SOUTH", "WEST", "EAST", "CAMPUS", "BRANCH", "CORE", "HUB", "EDGE", "DR",
              "METRO", "FIELD", "COAST", "OPS", "STAGE", "ALPHA", "DELTA", "HARBOR", "CEDAR", "RIVER", "RIDGE", "LAKE")[index - 1]
    names = {role: f"{prefix}{role.upper()}" for role in ("mgmt", "router", "web", "web2", "dns", "dns2", "vpn", "client", "ssh")}
    group = f"{prefix}-DMZ"
    role_data = [
        ("mgmt", "openssh", "management host", "management", "control-plane"),
        ("router", "frr", "edge router", "routing", "routing"),
        ("web", "nginx", "primary web server", "web", "dmz"),
        ("web2", "haproxy" if index % 3 else "nginx", "secondary web server", "web", "dmz"),
        ("dns", "bind", "primary DNS", "dns", "infrastructure"),
        ("dns2", "bind", "secondary DNS", "dns", "infrastructure"),
        ("vpn", "openvpn", "VPN gateway", "vpn-server", "remote-access"),
        ("client", "openvpn", "VPN client", "vpn-client", "clients"),
        ("ssh", "openssh", "SSH jump host", "ssh", "management"),
    ]
    captured = datetime(2026, 12, 18, 0, index, tzinfo=timezone.utc)
    snapshots, registry = [], {}
    shared_alias = index % 2 == 0
    has_second_dns = index % 3 != 1
    for offset, (role, product, alias, role_name, zone) in enumerate(role_data):
        if role == "dns2" and not has_second_dns:
            continue
        name = names[role]
        registry[name] = product
        if role == "vpn" and index % 4 == 0:
            continue
        component, binary, versions = SOFTWARE[product]
        version = versions[(offset + index) % len(versions)]
        if product == "openvpn":
            component = "openvpn-server" if role == "vpn" else "openvpn-client"
        aliases = [alias]
        if role == "web" or (role == "web2" and shared_alias):
            aliases.append("public web")
        stale = role == "router" and index % 4 == 1
        partial = role == "dns" and index % 4 == 2
        package = f"{version}-1ubuntu0.{1 + index % 6}"
        observed = SoftwareFacts(product_id=product, component=component, version=None if partial else version,
                                 binary=binary, binary_sha256=signature(f"fixture:{prefix}:{role}:{version}"),
                                 package_version=None if partial else package, running=None if partial else True,
                                 evidence={"scope": "experiment_target", "collector": "ansible"})
        snapshots.append(DeviceSnapshot(
            device_id=name, collected_at=captured - timedelta(seconds=480 if stale else 15 + offset),
            boot_id=f"fixture-{prefix.lower()}-{role}", management_ip=f"10.{40 + index}.{offset + 1}.10",
            collection_status="partial" if partial else "collected", os={"name": "ubuntu", "version": "24.04"},
            software=[observed], packages=[] if partial else [{"name": product, "version": package}],
            network={"role": role_name, "zone": zone, "aliases": aliases,
                     "groups": [group] if zone == "dmz" else []},
            errors=["Package version was unavailable"] if partial else [],
            limitations=["Synthetic Collector fixture"],
        ))
    return freeze(snapshots, registry, captured), {**names, "group": group, "shared_alias": shared_alias}


def scenario_targets(names: dict, index: int):
    cve = ("CVE-2024-7347", "CVE-2024-24989", "CVE-2025-23419")[index % 3]
    dns_cve = ("CVE-2023-3341", "CVE-2024-0760", "CVE-2025-40777")[index % 3]
    version = ("1.24.0", "1.26.3", "1.28.0")[index % 3]
    year = (2024, 2025, 2023)[index % 3]
    slots = {**names, "cve": cve, "dns_cve": dns_cve, "version": version, "year": year}

    def check(scope, *target_ids, **fields):
        return QueryTarget(intent="check_cve", scope=scope, target_ids=list(target_ids), **fields)

    def lookup(scope, *target_ids, **fields):
        return QueryTarget(intent="lookup_published", scope=scope, target_ids=list(target_ids), **fields)

    def unknown(reason):
        return QueryTarget(intent="unknown", reason=reason)

    targets = {
        "device_cve": check("device", names["web"], cve_id=cve),
        "device_alias": check("device", names["dns"], cve_id=dns_cve),
        "two_named_devices": check("device", names["web"], names["web2"], cve_id=cve),
        "fleet_cve": check("fleet", cve_id=dns_cve),
        "fleet_product_cve": check("fleet", cve_id=cve, product_id="nginx"),
        "group_cve": check("group", names["group"], cve_id=cve),
        "software_cve": check("software_version", cve_id=cve, product_id="nginx", version=version),
        "describe_cve": QueryTarget(intent="describe_cve", scope="public_cve", cve_id=cve),
        "describe_cve_fields": QueryTarget(intent="describe_cve", scope="public_cve", cve_id=dns_cve),
        "published_fleet": lookup("fleet"),
        "known_fleet": lookup("fleet"),
        "explicit_cves_fleet": lookup("fleet"),
        "published_device": lookup("device", names["client"]),
        "published_group": lookup("group", names["group"]),
        "published_version": lookup("software_version", product_id="nginx", version=version),
        "published_filtered": lookup("device", names["web"], filters=Filters(published_year=year, severity="high")),
        "published_year_fleet": lookup("fleet", filters=Filters(published_year=year)),
        "published_severity_group": lookup("group", names["group"], filters=Filters(severity="critical")),
        "authoritative_inventory": check("device", names["web"], cve_id=cve, product_id="nginx"),
        "coverage_independent": check("device", names["vpn"], cve_id="CVE-2024-28882"),
        "context_changes_alias": unknown("ambiguous_target") if names["shared_alias"] else check("device", names["web"], cve_id=cve),
        "investigate_fleet": unknown("out_of_scope"),
        "investigate_device": unknown("out_of_scope"),
        "live_investigation": unknown("out_of_scope"),
        "unknown_device": unknown("unknown_target"),
        "unknown_group": unknown("unknown_target"),
        "ambiguous_request": unknown("unclear_intent"),
        "missing_version": unknown("missing_version"),
        "unsupported_filter": unknown("unsupported_filter"),
        "non_cve_request": unknown("out_of_scope"),
    }
    return targets, slots


def live_examples(path: Path):
    source = CollectorInventory.model_validate_json(path.read_bytes())
    snapshots = []
    for number, observed in enumerate(source.snapshots, start=1):
        facts = observed.model_dump(exclude={"snapshot_id"})
        facts["management_ip"] = f"192.0.2.{number}"
        facts["boot_id"] = f"lab-sanitized-{number}"
        snapshots.append(DeviceSnapshot.model_validate(facts))
    registry = {item.device_id: item.product_id for item in source.devices}
    captured = max(item.collected_at for item in snapshots) + timedelta(seconds=30)
    yield freeze(snapshots, registry, captured), [
        ("lab_device_cve", "On the enrolled WEB VM, does CVE-2024-7347 apply?",
         QueryTarget(intent="check_cve", scope="device", target_ids=["WEB"], cve_id="CVE-2024-7347")),
        ("lab_device_list", "List the disclosed vulnerabilities that apply to the enrolled DNS VM.",
         QueryTarget(intent="lookup_published", scope="device", target_ids=["DNS"])),
        ("lab_fleet_cve", "Across the entire lab, is any registered machine affected by CVE-2023-3341?",
         QueryTarget(intent="check_cve", scope="fleet", cve_id="CVE-2023-3341")),
        ("lab_missing_group", "Which published vulnerabilities affect the DMZ group in this snapshot?",
         QueryTarget(intent="unknown", reason="unknown_target")),
        ("lab_published_fleet", "List the advisories already published for the five devices in this lab.",
         QueryTarget(intent="lookup_published", scope="fleet")),
        ("lab_investigate", "Investigate the lab and find vulnerabilities that have never been reported.",
         QueryTarget(intent="unknown", reason="out_of_scope")),
    ]


def build_rows(lab_snapshot: Path | None):
    templates = json.loads(QUESTION_TEMPLATES.read_text(encoding="utf-8"))
    for split, indices in SPLITS.items():
        for index in indices:
            inventory, names = make_inventory(index)
            targets, slots = scenario_targets(names, index)
            inventory_id = f"synthetic-{index:02}"
            for scenario, target in targets.items():
                variants = templates[scenario]
                question = variants[split]
                if split == "train" and index % 3 == 0:
                    question = variants.get("train_alternate", question)
                yield make_row(split, scenario, inventory_id, "synthetic", question.format(**slots), inventory, target)
    if lab_snapshot:
        for inventory, rows in live_examples(lab_snapshot):
            for scenario, question, target in rows:
                yield make_row("train", scenario, "lab-sanitized-01", "sanitized_lab", question, inventory, target)


def make_row(split, scenario, inventory_id, source, question, inventory, target):
    return {
        "sample_id": f"{inventory_id}-{scenario}",
        "split": split,
        "scenario": scenario,
        "inventory_id": inventory_id,
        "inventory_source": source,
        "instruction": INSTRUCTION,
        "input_question": question,
        "input_collector_snapshot": encode(inventory),
        "output_json": encode(target.model_dump(mode="json")),
    }


def validate(rows: list[dict]) -> dict:
    seen_ids = set()
    seen_inputs = set()
    split_questions = defaultdict(set)
    split_inventories = defaultdict(set)
    inventory_keys = {}
    for row in rows:
        sample_id = row["sample_id"]
        if sample_id in seen_ids or not row["input_question"].strip() or row["instruction"] != INSTRUCTION:
            raise ValueError(f"Invalid or duplicate example {sample_id}")
        seen_ids.add(sample_id)
        split = row["split"]
        raw = row["input_collector_snapshot"]
        fingerprint = signature(raw)
        if fingerprint not in inventory_keys:
            payload = json.loads(raw)
            inventory = CollectorInventory.model_validate(payload)
            by_device = {item.device_id: item for item in inventory.snapshots}
            device_ids = {item.device_id for item in inventory.devices}
            ready = sum(item.status == "ready" for item in inventory.devices)
            if (payload["expected_devices"] != len(device_ids) or not set(by_device) <= device_ids
                    or payload["ready_devices"] != ready or payload["complete"] != (ready == len(device_ids))):
                raise ValueError(f"Collector coverage differs from snapshot rows in {sample_id}")
            for device in inventory.devices:
                observed = by_device.get(device.device_id)
                if (observed is None) != (device.status == "missing"):
                    raise ValueError(f"Invalid observation coverage for {sample_id}")
                if observed and device.snapshot_id != observed.snapshot_id:
                    raise ValueError(f"Observation identity mismatch for {sample_id}")
            group_ids = {group for observation in inventory.snapshots for group in observation.network.get("groups", [])}
            inventory_keys[fingerprint] = (device_ids, group_ids)
        target = QueryTarget.model_validate_json(row["output_json"])
        device_ids, group_ids = inventory_keys[fingerprint]
        if target.scope == "device" and set(target.target_ids) - device_ids:
            raise ValueError(f"Unknown device in gold output {sample_id}")
        if target.scope == "group" and set(target.target_ids) - group_ids:
            raise ValueError(f"Unknown group in gold output {sample_id}")
        if target.cve_id and target.cve_id not in row["input_question"].upper():
            raise ValueError(f"CVE in gold output absent from {sample_id}")
        question = re.sub(r"[^a-z0-9]+", " ", row["input_question"].lower()).strip()
        if (question, fingerprint) in seen_inputs:
            raise ValueError(f"Duplicate question and inventory in {sample_id}")
        seen_inputs.add((question, fingerprint))
        split_questions[split].add(question)
        split_inventories[split].add(fingerprint)
    for split, group in split_questions.items():
        others = set().union(*(value for key, value in split_questions.items() if key != split))
        if group & others:
            raise ValueError(f"Repeated questions across splits: {group & others}")
        other_inventories = set().union(*(value for key, value in split_inventories.items() if key != split))
        if split_inventories[split] & other_inventories:
            raise ValueError(f"Repeated Collector snapshot across splits: {split}")
    return {"rows": dict(Counter(row["split"] for row in rows)), "inventories": len(inventory_keys),
            "intents": dict(Counter(json.loads(row["output_json"])["intent"] for row in rows))}


def export_messages(rows: list[dict], destination: Path, *, scope_router_input: bool = False) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    for split in SPLITS:
        with (destination / f"{split}.jsonl").open("w", encoding="utf-8") as output:
            for row in rows:
                if row["split"] != split:
                    continue
                question = row["input_question"]
                snapshot = json.loads(row["input_collector_snapshot"])
                if scope_router_input:
                    system = SCOPE_PROMPT
                    payload = scope_payload(question, CollectorInventory.model_validate(snapshot))
                else:
                    system = row["instruction"]
                    payload = {"question": question, "collector_snapshot": snapshot}
                messages = [dict(role="system", content=system), dict(role="user", content=encode(payload)),
                            dict(role="assistant", content=row["output_json"])]
                output.write(encode({"messages": messages, "sample_id": row["sample_id"]}) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", required=True, type=Path)
    parser.add_argument("--lab-snapshot", type=Path)
    parser.add_argument("--export-jsonl", type=Path, help="Convert an existing CSV to the repo's SFT message format")
    parser.add_argument("--scope-router-input", action="store_true", help="Export the runtime scope router's prompt and input fields")
    args = parser.parse_args()
    if args.export_jsonl:
        with args.csv.open(encoding="utf-8-sig", newline="") as file:
            rows = list(csv.DictReader(file))
        print(encode(validate(rows)))
        export_messages(rows, args.export_jsonl, scope_router_input=args.scope_router_input)
        return
    rows = list(build_rows(args.lab_snapshot))
    print(encode(validate(rows)))
    args.csv.parent.mkdir(parents=True, exist_ok=True)
    with args.csv.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()

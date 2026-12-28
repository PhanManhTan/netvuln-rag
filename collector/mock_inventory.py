"""Build a collector snapshot from simulated device observations."""

from datetime import datetime, timezone
import hashlib
import re

from collector.models import (
    CollectorInventory,
    DeviceCoverage,
    DeviceSnapshot,
    ObservedSnapshot,
    canonical_snapshot_bytes,
)


_MOCK_DEVICE = re.compile(r"([A-Za-z][A-Za-z0-9]*(?:-[ABab])?)=([a-z][a-z0-9_]*):([A-Za-z0-9][A-Za-z0-9.+~_-]*)")


def parse_mock_device(text: str) -> dict:
    """Turn NAME=PRODUCT:VERSION, such as WEB=nginx:1.24.0, into one mock observation."""
    match = _MOCK_DEVICE.fullmatch(text.strip())
    if match is None:
        raise ValueError(f"Expected NAME=PRODUCT:VERSION, for example WEB=nginx:1.24.0, but got {text!r}")
    name, product, version = match.groups()
    return {
        "device_id": name.upper(), "boot_id": "mock", "management_ip": "192.0.2.1",
        "collection_status": "collected", "os": {},
        "software": [{"product_id": product, "component": "sshd" if product == "openssh" else product,
                      "version": version, "running": True}],
    }


def build_mock_inventory(observations: list[dict]) -> CollectorInventory:
    if not isinstance(observations, list) or any(not isinstance(item, dict) for item in observations):
        raise ValueError("Expected a list of mock device observations")

    collected_at = datetime.now(timezone.utc)
    devices: list[DeviceCoverage] = []
    snapshots: list[ObservedSnapshot] = []
    for item in observations:
        snapshot = DeviceSnapshot.model_validate({**item, "collected_at": collected_at})
        snapshot_id = hashlib.sha256(canonical_snapshot_bytes(snapshot)).hexdigest()
        products = {software.product_id for software in snapshot.software}
        devices.append(DeviceCoverage(
            device_id=snapshot.device_id,
            product_id=next(iter(products)) if len(products) == 1 else None,
            status="ready" if snapshot.collection_status == "collected" and not snapshot.errors else "incomplete",
            snapshot_id=snapshot_id,
        ))
        snapshots.append(ObservedSnapshot(snapshot_id=snapshot_id, **snapshot.model_dump()))
    return CollectorInventory(schema_version=1, devices=devices, snapshots=snapshots)

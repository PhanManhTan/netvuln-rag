"""Build a collector snapshot from simulated device observations."""

from datetime import datetime, timezone
import hashlib

from collector.models import (
    CollectorInventory,
    DeviceCoverage,
    DeviceSnapshot,
    ObservedSnapshot,
    canonical_snapshot_bytes,
)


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

"""Build the question and reduced inventory that the scope router reads."""

from __future__ import annotations

from typing import Any

from collector.models import CollectorInventory


def scope_payload(question: str, inventory: CollectorInventory | None, device_id: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"question": question, "collector_snapshot": None}
    if inventory is not None:
        payload["collector_snapshot"] = {
            "schema_version": inventory.schema_version,
            "devices": [item.model_dump(mode="json") for item in inventory.devices],
            "snapshots": [
                {"device_id": item.device_id, "network": {
                    key: item.network[key] for key in ("aliases", "groups") if key in item.network
                }} for item in inventory.snapshots
            ],
        }
    if device_id:
        payload["device_id"] = device_id.upper()
    return payload

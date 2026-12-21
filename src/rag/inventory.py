"""Read collector inventory and resolve the target of a device question."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
from typing import Literal
from urllib.parse import urlsplit

import requests

from collector.models import CollectorInventory, DeviceCoverage, ObservedSnapshot, SoftwareFacts
from config.settings import Settings


_DEVICE_SCOPE = re.compile(
    r"\b(?:our|my|this)\s+(?:[\w-]+\s+){0,3}(?:server|router|firewall|gateway|device|host|service)\b"
    r"|\b(?:what|which)\s+version\b[^?.]{0,100}\b(?:running|installed)\b"
    r"|\b(?:máy chủ|thiết bị|bộ định tuyến|tường lửa)[\w\s-]{0,40}\b(?:của|đang|hiện tại)\b",
    re.IGNORECASE,
)
_SSH_SERVER = re.compile(r"\b(?:(?:open\s*)?ssh\s+(?:server|service)|sshd|máy chủ ssh|dịch vụ ssh)\b", re.IGNORECASE)
_DEVICE_ALIAS = re.compile(r"\b[A-Z][A-Z0-9]*-[AB]\b", re.IGNORECASE)
_OBSERVED_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,63}")


class InventoryUnavailable(RuntimeError):
    """The configured collector source could not supply a valid snapshot."""


@dataclass(frozen=True)
class ObservedService:
    device_id: str
    product_id: str
    component: str
    version: str
    collected_at: str


@dataclass(frozen=True)
class InventorySelection:
    status: Literal["ready", "unknown_device", "ambiguous", "incomplete"]
    device_ids: tuple[str, ...]
    service: ObservedService | None = None


def is_device_question(question: str) -> bool:
    return bool(_DEVICE_SCOPE.search(question) or _DEVICE_ALIAS.search(question))


def read_inventory(settings: Settings) -> CollectorInventory:
    try:
        if settings.collector_snapshot_file is not None:
            payload = json.loads(settings.collector_snapshot_file.read_text(encoding="utf-8"))
        else:
            url = urlsplit(settings.collector_url)
            if (url.scheme != "https" or not url.hostname or url.username is not None
                    or url.password is not None or url.query or url.fragment or not settings.collector_read_token):
                raise ValueError("HTTPS collector URL and reader credential required")
            response = requests.get(
                f"{settings.collector_url.rstrip('/')}/v1/snapshot",
                headers={"Authorization": f"Bearer {settings.collector_read_token}"},
                timeout=settings.collector_timeout, allow_redirects=False,
                verify=str(settings.collector_ca_file) if settings.collector_ca_file else True,
            )
            if response.status_code != 200:
                raise ValueError("Collector rejected the inventory request")
            payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("Expected a collector snapshot object")
        return CollectorInventory.model_validate(payload.get("collector_snapshot", payload))
    except (OSError, ValueError, requests.RequestException) as exc:
        raise InventoryUnavailable("Collector inventory is unavailable") from exc


def named_devices(inventory: CollectorInventory, question: str) -> set[str]:
    aliases = {item.device_id: item.network.get("aliases", []) for item in inventory.snapshots}
    ids = set()
    for device in inventory.devices:
        names = aliases.get(device.device_id)
        for name in [device.device_id, *(names if isinstance(names, list) else [])]:
            if isinstance(name, str) and name.strip() and re.search(
                rf"(?<![\w-]){re.escape(name)}(?![\w-])", question, re.IGNORECASE,
            ):
                ids.add(device.device_id)
    return ids


def select_service(
    inventory: CollectorInventory, question: str, product_id: str | None, device_id: str | None, max_age: float,
    *, reference_time: datetime | None = None,
) -> InventorySelection:
    snapshots = {item.device_id: item for item in inventory.snapshots}
    ssh_server = bool(_SSH_SERVER.search(question))
    if device_id is not None:
        candidates = [item for item in inventory.devices if item.device_id == device_id]
    else:
        ids = named_devices(inventory, question)
        named = [item for item in inventory.devices if item.device_id in ids]
        candidates = named if named or _DEVICE_ALIAS.search(question) else [
            item for item in inventory.devices
            if _matches_requested_service(item, snapshots.get(item.device_id), product_id, ssh_server)
        ]
    device_ids = tuple(sorted(item.device_id for item in candidates))
    if len(candidates) != 1:
        return InventorySelection("ambiguous" if candidates else "unknown_device", device_ids)

    entry = candidates[0]
    snapshot = snapshots.get(entry.device_id)
    if snapshot is None or entry.snapshot_id != snapshot.snapshot_id or entry.status != "ready":
        return InventorySelection("incomplete", device_ids)
    age = ((reference_time or datetime.now(timezone.utc)) - snapshot.collected_at).total_seconds()
    if not -120 <= age <= max_age or snapshot.collection_status != "collected" or snapshot.errors:
        return InventorySelection("incomplete", device_ids)
    running = [item for item in snapshot.software if item.running is True and not item.error
               and _software_matches(item, product_id, ssh_server)]
    if len(running) != 1:
        return InventorySelection("ambiguous" if running else "incomplete", device_ids)
    item = running[0]
    if not item.version or not all(_OBSERVED_TOKEN.fullmatch(value) for value in (item.version, item.component, item.product_id)):
        return InventorySelection("incomplete", device_ids)
    return InventorySelection("ready", device_ids, ObservedService(
        entry.device_id, item.product_id, item.component, item.version, snapshot.collected_at.isoformat(),
    ))


def _software_matches(software: SoftwareFacts, product_id: str | None, ssh_server: bool) -> bool:
    return (product_id is None or software.product_id == product_id) and (
        not ssh_server or software.component.casefold() == "sshd"
    )


def _matches_requested_service(
    entry: DeviceCoverage, snapshot: ObservedSnapshot | None, product_id: str | None, ssh_server: bool,
) -> bool:
    if snapshot and snapshot.software:
        return any(_software_matches(item, product_id, ssh_server) for item in snapshot.software)
    expected = product_id or ("openssh" if ssh_server else None)
    return expected is None or entry.product_id is None or expected == entry.product_id

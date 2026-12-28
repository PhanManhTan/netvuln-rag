"""Read collector inventory and resolve the target of a device question."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import requests

from collector.mock_inventory import build_mock_inventory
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
            if isinstance(payload, list):  # A hand-written device list, such as mock_inventory.example.json.
                return build_mock_inventory(payload)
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


ROLES_FILE = Path(__file__).resolve().parents[1] / "config" / "roles.json"


@lru_cache(maxsize=4)
def role_config(path: Path = ROLES_FILE) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    """Default product roles and the words that name each role. Edit roles.json, not the code."""
    data = json.loads(path.read_text(encoding="utf-8"))
    product_roles = {product: tuple(roles) for product, roles in data["product_roles"].items()}
    role_terms = {role: tuple(terms) for role, terms in data["role_terms"].items()}
    return product_roles, role_terms


def _role_name(value: str) -> str:
    """Manifest roles such as dns_server or web_server name the same roles as dns or web."""
    name = " ".join(value.strip().lower().replace("_", " ").replace("-", " ").split())
    return name.removesuffix(" server") if name != "server" else name


def device_roles(entry: DeviceCoverage, snapshot: ObservedSnapshot | None) -> tuple[str, ...]:
    """Roles declared for the device, otherwise the default roles of the products it runs.

    Precedence: network.roles, then the deployment_role the Collector copies from the experiment
    manifest into software evidence (dns_server -> dns), then the product defaults in roles.json.
    A declared role wins, so an OpenVPN client is not taken for a VPN server.
    """
    reported = snapshot.network.get("roles") if snapshot else None
    if isinstance(reported, list) and all(isinstance(role, str) for role in reported) and reported:
        return tuple(dict.fromkeys(_role_name(role) for role in reported if role.strip()))
    product_roles, _ = role_config()
    software = list(snapshot.software) if snapshot else []
    deployed = [_role_name(item.evidence["deployment_role"]) for item in software
                if isinstance(item.evidence.get("deployment_role"), str) and item.evidence["deployment_role"].strip()]
    if deployed:
        return tuple(dict.fromkeys(deployed))
    products = [item.product_id for item in software]
    if not products and entry.product_id:
        products = [entry.product_id]
    return tuple(dict.fromkeys(role for product in products for role in product_roles.get(product, ())))


def _names_role(role: str, question: str) -> bool:
    _, role_terms = role_config()
    for term in role_terms.get(role, (role,)):
        if re.search(rf"(?<![\w-]){re.escape(term)}(?:e?s)?(?![\w-])", question, re.IGNORECASE):
            return True
    return False


def role_hosts(inventory: CollectorInventory, question: str) -> tuple[tuple[str, ...], frozenset[str] | None]:
    """Devices whose role is named in the question, and the products that serve that role on them."""
    snapshots = {item.device_id: item for item in inventory.snapshots}
    product_roles, _ = role_config()
    hosts, products, explicit = [], set(), False
    for entry in inventory.devices:
        snapshot = snapshots.get(entry.device_id)
        named = [role for role in device_roles(entry, snapshot) if _names_role(role, question)]
        if not named:
            continue
        hosts.append(entry.device_id)
        software = [item.product_id for item in snapshot.software] if snapshot and snapshot.software else []
        matching = {product for product in software or [entry.product_id] if product
                    and set(product_roles.get(product, ())) & set(named)}
        # A role set by the Collector may not match a known product, so then check every service.
        explicit = explicit or not matching
        products.update(matching)
    return tuple(sorted(hosts)), None if explicit or not products else frozenset(products)


def group_devices(inventory: CollectorInventory, question: str) -> set[str]:
    """Devices whose registered group is named in the question."""
    members = set()
    for snapshot in inventory.snapshots:
        groups = snapshot.network.get("groups")
        if isinstance(groups, list) and any(
            isinstance(g, str) and g.strip()
            and re.search(rf"(?<![\w-]){re.escape(g)}(?![\w-])", question, re.IGNORECASE)
            for g in groups
        ):
            members.add(snapshot.device_id)
    return members


def hosts_running(inventory: CollectorInventory, products: frozenset[str]) -> tuple[str, ...]:
    """Registered devices that report one of the products, including stopped or unversioned ones."""
    snapshots = {item.device_id: item for item in inventory.snapshots}
    hosts = []
    for entry in inventory.devices:
        snapshot = snapshots.get(entry.device_id)
        reported = {item.product_id for item in snapshot.software} if snapshot and snapshot.software else set()
        if reported & products or (not reported and entry.product_id in products):
            hosts.append(entry.device_id)
    return tuple(sorted(hosts))


@dataclass(frozen=True)
class DeviceObservation:
    """One checked service, or the reason a registered device could not be checked."""

    device_id: str
    status: Literal["ready", "incomplete", "no_service"]
    product_id: str | None = None
    service: ObservedService | None = None


def select_service(
    inventory: CollectorInventory, question: str, product_id: str | None, device_id: str | None, max_age: float,
    *, reference_time: datetime | None = None, products: frozenset[str] | None = None,
) -> InventorySelection:
    snapshots = {item.device_id: item for item in inventory.snapshots}
    ssh_server = bool(_SSH_SERVER.search(question))
    wanted = frozenset({product_id}) if product_id else products
    if device_id is not None:
        candidates = [item for item in inventory.devices if item.device_id == device_id]
    else:
        ids = named_devices(inventory, question)
        named = [item for item in inventory.devices if item.device_id in ids]
        candidates = named if named or _DEVICE_ALIAS.search(question) else [
            item for item in inventory.devices
            if _matches_requested_service(item, snapshots.get(item.device_id), wanted, ssh_server)
        ]
    device_ids = tuple(sorted(item.device_id for item in candidates))
    if len(candidates) != 1:
        return InventorySelection("ambiguous" if candidates else "unknown_device", device_ids)

    entry = candidates[0]
    snapshot = snapshots.get(entry.device_id)
    if not _usable_snapshot(entry, snapshot, max_age, reference_time):
        return InventorySelection("incomplete", device_ids)
    running = [item for item in snapshot.software if item.running is True and not item.error
               and _software_matches(item, wanted, ssh_server)]
    if len(running) != 1:
        return InventorySelection("ambiguous" if running else "incomplete", device_ids)
    service = _observed(entry.device_id, running[0], snapshot)
    if service is None:
        return InventorySelection("incomplete", device_ids)
    return InventorySelection("ready", device_ids, service)


def observe_devices(
    inventory: CollectorInventory, max_age: float, *, products: frozenset[str] | None = None,
    device_ids: tuple[str, ...] | None = None, reference_time: datetime | None = None,
) -> list[DeviceObservation]:
    """Check every requested device and every running service, keeping hosts that cannot be checked."""
    snapshots = {item.device_id: item for item in inventory.snapshots}
    observations = []
    for entry in sorted(inventory.devices, key=lambda item: item.device_id):
        if device_ids is not None and entry.device_id not in device_ids:
            continue
        snapshot = snapshots.get(entry.device_id)
        reported = [item for item in (snapshot.software if snapshot else [])
                    if products is None or item.product_id in products]
        if products is not None and not reported and entry.product_id not in products:
            continue
        if not _usable_snapshot(entry, snapshot, max_age, reference_time):
            observations.append(DeviceObservation(entry.device_id, "incomplete", entry.product_id))
            continue
        if not reported:
            observations.append(DeviceObservation(entry.device_id, "no_service", entry.product_id))
            continue
        for item in reported:
            service = _observed(entry.device_id, item, snapshot) if item.running is True and not item.error else None
            observations.append(DeviceObservation(
                entry.device_id, "ready" if service else "incomplete", item.product_id, service,
            ))
    return observations


def _usable_snapshot(
    entry: DeviceCoverage, snapshot: ObservedSnapshot | None, max_age: float, reference_time: datetime | None,
) -> bool:
    if snapshot is None or entry.snapshot_id != snapshot.snapshot_id or entry.status != "ready":
        return False
    age = ((reference_time or datetime.now(timezone.utc)) - snapshot.collected_at).total_seconds()
    return -120 <= age <= max_age and snapshot.collection_status == "collected" and not snapshot.errors


def _observed(device_id: str, item: SoftwareFacts, snapshot: ObservedSnapshot) -> ObservedService | None:
    if not item.version or not all(
        _OBSERVED_TOKEN.fullmatch(value) for value in (item.version, item.component, item.product_id)
    ):
        return None
    return ObservedService(device_id, item.product_id, item.component, item.version, snapshot.collected_at.isoformat())


def _software_matches(software: SoftwareFacts, products: frozenset[str] | None, ssh_server: bool) -> bool:
    return (products is None or software.product_id in products) and (
        not ssh_server or software.component.casefold() == "sshd"
    )


def _matches_requested_service(
    entry: DeviceCoverage, snapshot: ObservedSnapshot | None, products: frozenset[str] | None, ssh_server: bool,
) -> bool:
    if snapshot and snapshot.software:
        return any(_software_matches(item, products, ssh_server) for item in snapshot.software)
    expected = products or (frozenset({"openssh"}) if ssh_server else None)
    return expected is None or entry.product_id is None or entry.product_id in expected

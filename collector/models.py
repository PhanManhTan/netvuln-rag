"""Inventory contracts shared by agents, the collector and experiment checks."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class SoftwareFacts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_id: str
    component: str
    version: str | None = None
    binary: str | None = None
    binary_sha256: str | None = None
    package_version: str | None = None
    running: bool | None = None
    configuration: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class DeviceSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    device_id: str = Field(pattern=r"^[A-Z][A-Z0-9]*(?:-[AB])?$")
    collected_at: datetime
    boot_id: str
    management_ip: str
    collection_status: Literal["collected", "partial", "error"]
    os: dict[str, str]
    software: list[SoftwareFacts] = Field(max_length=256)
    packages: list[dict[str, str]] = Field(default_factory=list, max_length=10000)
    network: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list, max_length=256)
    limitations: list[str] = Field(default_factory=list, max_length=256)

    @field_validator("collected_at")
    @classmethod
    def timestamp_requires_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Snapshot timestamp requires a timezone")
        return value.astimezone(timezone.utc)


class DeviceCoverage(BaseModel):
    device_id: str
    product_id: str | None = None
    status: Literal["ready", "incomplete", "missing"]
    snapshot_id: str | None = None


class ObservedSnapshot(DeviceSnapshot):
    snapshot_id: str


class CollectorInventory(BaseModel):
    schema_version: Literal[1]
    devices: list[DeviceCoverage]
    snapshots: list[ObservedSnapshot]

    @model_validator(mode="after")
    def reject_duplicate_devices(self) -> "CollectorInventory":
        if len({item.device_id for item in self.devices}) != len(self.devices):
            raise ValueError("Duplicate device in collector snapshot")
        if len({item.device_id for item in self.snapshots}) != len(self.snapshots):
            raise ValueError("Duplicate device observations in collector snapshot")
        return self


def canonical_snapshot_bytes(snapshot: DeviceSnapshot) -> bytes:
    value = snapshot.model_dump(mode="json")
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

"""Serve current, simulated device observations without an agent or Ansible."""

import hmac
import json
import os
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request

from collector.mock_inventory import build_mock_inventory
from collector.models import CollectorInventory
from collector.server import token_digest
from config.settings import PROJECT_ROOT


def read_mock_inventory(path: Path) -> CollectorInventory:
    return build_mock_inventory(json.loads(path.read_text(encoding="utf-8")))


def create_mock_app(inventory_file: Path, read_token: str) -> FastAPI:
    if not read_token:
        raise ValueError("Set COLLECTOR_READ_TOKEN to serve mock inventory")
    expected_token = token_digest(read_token)
    app = FastAPI(title="Mock collector")

    @app.get("/v1/snapshot")
    def snapshot(request: Request) -> CollectorInventory:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token or not hmac.compare_digest(token_digest(token), expected_token):
            raise HTTPException(401, "Invalid collector credential")
        try:
            return read_mock_inventory(inventory_file)
        except (OSError, ValueError) as exc:
            raise HTTPException(503, "Mock inventory unavailable or invalid") from exc

    return app


def app_factory() -> FastAPI:
    load_dotenv(PROJECT_ROOT / ".env")
    inventory_file = os.getenv("COLLECTOR_MOCK_INVENTORY_FILE", "").strip()
    if not inventory_file:
        raise ValueError("Set COLLECTOR_MOCK_INVENTORY_FILE to a JSON file")
    return create_mock_app(Path(inventory_file), os.getenv("COLLECTOR_READ_TOKEN", ""))

"""Shared fixtures. Every secret in this file is fake."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arethusa.config import Settings

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(scope="session")
def secrets() -> dict[str, str]:
    return json.loads((FIXTURES / "secrets.json").read_text(encoding="utf-8"))


@pytest.fixture
def settings() -> Settings:
    return Settings()

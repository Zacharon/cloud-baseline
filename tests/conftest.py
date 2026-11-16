"""Shared fixtures.

The slow part of this suite is one full run of the gate (`demo.run_all`), done once per
session. Every test that asserts on real scanner behaviour reads that one run.

Set CLOUD_BASELINE_REUSE_RUN=1 to reuse the run that `python demo.py` just wrote to
.build/last_run.json instead of running the gate again. CI does this, because the step
before pytest is `python demo.py`.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import demo  # noqa: E402


@pytest.fixture(scope="session")
def tools() -> dict[str, str]:
    try:
        return {name: demo.find_tool(name) for name in demo.TOOL_ENV}
    except demo.GateError as exc:
        pytest.fail(str(exc), pytrace=False)


@pytest.fixture(scope="session")
def results(tools: dict[str, str]) -> dict:
    last_run = demo.BUILD_DIR / "last_run.json"
    if os.environ.get("CLOUD_BASELINE_REUSE_RUN") == "1" and last_run.exists():
        return json.loads(last_run.read_text(encoding="utf-8"))
    try:
        return demo.run_all(**tools)
    except demo.GateError as exc:
        pytest.fail(str(exc), pytrace=False)


@pytest.fixture(scope="session")
def steps(results: dict) -> dict[tuple[str, str], dict]:
    return {(s["target"], s["check"]): s for s in results["steps"]}

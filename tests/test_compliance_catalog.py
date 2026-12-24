"""Tests for official uupdp-mcp-skill>=1.1.0 integration and graceful fallback."""

from __future__ import annotations

import builtins
import sys
from typing import Any

import pytest

from pdp_tracker.compliance import (
    CORE_CONTROL_IDS,
    LEGAL_DISCLAIMER,
    load_compliance_catalog,
    resolve_controls,
)


def test_live_uupdp_mcp_skill_integration() -> None:
    cat = load_compliance_catalog()
    assert cat["source"] == "uupdp-mcp-skill"
    assert cat["uupdp_mcp_installed"] is True
    assert cat["catalog_version"].startswith("1.1.")
    assert cat["tool_disclaimer"] == LEGAL_DISCLAIMER
    assert "bukan nasihat hukum" in cat["disclaimer"].lower()

    for cid in CORE_CONTROL_IDS:
        assert cid in cat["core_controls"]
        ctrl = cat["core_controls"][cid]
        assert ctrl["id"] == cid
        assert ctrl["article"]
        assert ctrl["pp33_2026"] is not None

    resolved = resolve_controls(list(CORE_CONTROL_IDS))
    assert len(resolved) == 4
    assert all(item["source"] == "uupdp-mcp-skill" for item in resolved)


def test_graceful_fallback_when_uupdp_mcp_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Explicit force_fallback
    fb = load_compliance_catalog(force_fallback=True)
    assert fb["source"] == "fallback"
    assert fb["uupdp_mcp_installed"] is False
    assert fb["disclaimer"] == LEGAL_DISCLAIMER
    for cid in CORE_CONTROL_IDS:
        assert cid in fb["core_controls"]

    # 2. Simulated missing package via import hook
    monkeypatch.delitem(sys.modules, "uupdp_mcp", raising=False)
    real_import = builtins.__import__

    def _blocked_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "uupdp_mcp" or name.startswith("uupdp_mcp."):
            raise ImportError("Simulated missing uupdp_mcp")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _blocked_import)
    cat = load_compliance_catalog()
    assert cat["source"] == "fallback"
    assert cat["uupdp_mcp_installed"] is False
    assert set(cat["core_controls"].keys()) == set(CORE_CONTROL_IDS)

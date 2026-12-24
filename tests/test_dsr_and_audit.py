"""Tests for full Pasal 5-13 DSR lifecycle and SHA-256 hash-chained audit tamper detection."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from pdp_tracker.store import PDPTrackerStore

ALL_PASAL_5_13_TYPES = [
    "access",
    "rectification",
    "deletion",
    "restriction",
    "objection_automated",
    "portability",
    "consent_withdrawal",
]


def test_full_dsr_lifecycle_all_seven_pasal_5_13_types(tmp_path: Path) -> None:
    store = PDPTrackerStore(tmp_path / "dsr.db")
    t0 = datetime(2026, 12, 21, 3, 0, tzinfo=UTC)

    created_ids: list[str] = []
    for idx, req_type in enumerate(ALL_PASAL_5_13_TYPES, start=1):
        dsr = store.add_dsr(
            subject_ref=f"subjek-sintetis-{idx:03d}",
            request_type=req_type,
            channel="privacy-portal",
            received_at=t0.isoformat(),
            data_categories=["biometrik"] if req_type == "deletion" else ["email"],
        )
        created_ids.append(dsr["id"])
        assert dsr["request_type"] == req_type
        assert "Pasal" in dsr["pasal_reference"]
        assert "uupdp-006-data-subject-rights" in dsr["linked_controls"]
        if req_type in {"deletion", "consent_withdrawal"}:
            assert "uupdp-043-retention-deletion" in dsr["linked_controls"]

    # Legacy alias ERASURE normalizes to deletion
    alias_dsr = store.add_dsr(subject_ref="subjek-legacy", request_type="ERASURE")
    assert alias_dsr["request_type"] == "deletion"

    # Unsupported type raises ValueError
    with pytest.raises(ValueError, match="Unsupported DSR request_type"):
        store.add_dsr(subject_ref="subjek-bad", request_type="unknown_right")

    # Walk through full lifecycle on first DSR
    first_id = created_ids[0]
    store.update_status("DSR", first_id, "IDENTITY_VERIFIED", note="KYC terverifikasi")
    store.update_status("DSR", first_id, "IN_PROGRESS", note="Ekstraksi salinan data")
    mid = store.get_dsr(first_id, now=t0 + timedelta(hours=65))
    assert mid is not None
    assert mid["sla_state"] == "SLA_WARNING"

    done = store.update_status("DSR", first_id, "FULFILLED", note="Salinan dikirim terenkripsi")
    assert done["status"] == "FULFILLED"
    assert done["sla_state"] == "SLA_CLOSED"

    chain = store.verify_chain()
    assert chain["valid"] is True
    assert chain["events_checked"] == len(ALL_PASAL_5_13_TYPES) + 1 + 3


def test_hash_chain_detects_mutation_and_row_deletion(tmp_path: Path) -> None:
    db_path = tmp_path / "audit_tamper.db"
    store = PDPTrackerStore(db_path)

    inc = store.add_incident(title="Uji rantai audit", affected_subjects=10)
    store.update_status("INCIDENT", inc["id"], "CONTAINED", note="Isolasi selesai")
    store.update_status("INCIDENT", inc["id"], "NOTIFIED_ALL", note="Notifikasi selesai")

    assert store.verify_chain()["valid"] is True
    assert len(store.list_audit_events()) == 3

    # 1. Tamper with details/actor on seq 2
    conn = sqlite3.connect(db_path)
    try:
        with conn:
            conn.execute("UPDATE audit_events SET actor = 'tampered-actor' WHERE seq = 2")
    finally:
        conn.close()

    tampered = store.verify_chain()
    assert tampered["valid"] is False
    assert tampered["broken_seq"] == 2
    assert "tampered" in tampered["reason"]

    # 2. Fresh DB: test deleting a middle row (sequence gap / prev_hash break)
    db_path2 = tmp_path / "audit_delete.db"
    store2 = PDPTrackerStore(db_path2)
    dsr = store2.add_dsr(subject_ref="subjek-del-1", request_type="deletion")
    store2.update_status("DSR", dsr["id"], "IN_PROGRESS")
    store2.update_status("DSR", dsr["id"], "FULFILLED")
    assert store2.verify_chain()["valid"] is True

    conn2 = sqlite3.connect(db_path2)
    try:
        with conn2:
            conn2.execute("DELETE FROM audit_events WHERE seq = 2")
    finally:
        conn2.close()

    gap = store2.verify_chain()
    assert gap["valid"] is False
    assert gap["broken_seq"] == 2
    assert "sequence gap" in gap["reason"]

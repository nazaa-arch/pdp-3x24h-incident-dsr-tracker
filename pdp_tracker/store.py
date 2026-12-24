"""SQLite persistence and tamper-evident SHA-256 hash-chained audit ledger
for UU PDP (UU No. 27/2022) & PP 33/2026 incidents and DSR cases.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from .compliance import LEGAL_DISCLAIMER, load_compliance_catalog, resolve_controls
from .models import (
    CLOSED_DSR_STATUSES,
    CLOSED_INCIDENT_STATUSES,
    DSR_TYPE_SPECS,
    VALID_DSR_STATUSES,
    VALID_INCIDENT_STATUSES,
    classify_data_categories,
    compute_audit_hash,
    compute_deadline_iso,
    compute_sla_status,
    generate_breach_notification_draft,
    normalize_dsr_type,
    parse_iso_utc,
    to_wib_iso,
    utc_now,
)

GENESIS_HASH = "0" * 64


class PDPTrackerStore:
    """SQLite-backed compliance tracker enforcing 3x24h deadlines and verifiable SHA-256 audit chains."""

    def __init__(self, db_path: str | Path = "pdp_tracker.db") -> None:
        self.db_path = str(db_path)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _ensure_column(self, conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}  # noqa: S608
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")  # noqa: S608

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    affected_subjects INTEGER NOT NULL,
                    data_categories TEXT NOT NULL,
                    status TEXT NOT NULL,
                    discovered_at TEXT NOT NULL,
                    deadline_at TEXT NOT NULL,
                    dpo_owner TEXT NOT NULL,
                    incident_vector TEXT NOT NULL DEFAULT '',
                    mitigation_actions TEXT NOT NULL DEFAULT '',
                    data_classification TEXT NOT NULL DEFAULT 'UMUM',
                    specific_categories TEXT NOT NULL DEFAULT '[]',
                    linked_controls TEXT NOT NULL DEFAULT '[]'
                );
                CREATE TABLE IF NOT EXISTS dsr_requests (
                    id TEXT PRIMARY KEY,
                    subject_ref TEXT NOT NULL,
                    request_type TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    status TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    deadline_at TEXT NOT NULL,
                    assignee TEXT NOT NULL,
                    data_categories TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '',
                    linked_controls TEXT NOT NULL DEFAULT '[]'
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                """
            )
            # Safe schema migration for pre-v0.2.0 SQLite databases.
            self._ensure_column(conn, "incidents", "incident_vector", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "incidents", "mitigation_actions", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "incidents", "data_classification", "TEXT NOT NULL DEFAULT 'UMUM'")
            self._ensure_column(conn, "incidents", "specific_categories", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "incidents", "linked_controls", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "dsr_requests", "data_categories", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "dsr_requests", "notes", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "dsr_requests", "linked_controls", "TEXT NOT NULL DEFAULT '[]'")

    def _append_audit(
        self,
        conn: sqlite3.Connection,
        entity_type: str,
        entity_id: str,
        action: str,
        actor: str,
        details: dict[str, Any],
        created_at: str,
    ) -> str:
        row = conn.execute("SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row["event_hash"] if row else GENESIS_HASH
        details_json = json.dumps(details, sort_keys=True, ensure_ascii=False)
        event_hash = compute_audit_hash(
            prev_hash=prev_hash,
            entity_type=entity_type,
            entity_id=entity_id,
            action=action,
            actor=actor,
            details_json=details_json,
            created_at=created_at,
        )
        conn.execute(
            """
            INSERT INTO audit_events (entity_type, entity_id, action, actor, details_json, created_at, prev_hash, event_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (entity_type, entity_id, action, actor, details_json, created_at, prev_hash, event_hash),
        )
        return event_hash

    def _next_id(self, conn: sqlite3.Connection, table: str, prefix: str) -> str:
        count = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"]  # noqa: S608
        return f"{prefix}-{count + 1:04d}"

    def add_incident(
        self,
        title: str,
        severity: str = "HIGH",
        affected_subjects: int = 0,
        data_categories: list[str] | None = None,
        dpo_owner: str = "DPO",
        discovered_at: str | None = None,
        incident_vector: str = "",
        mitigation_actions: str = "",
        actor: str = "dpo-cli",
    ) -> dict[str, Any]:
        """Register a personal data breach incident with a strict 72-hour notification deadline."""
        discovered_dt = parse_iso_utc(discovered_at) if discovered_at else utc_now()
        discovered_iso = discovered_dt.isoformat()
        deadline_iso = compute_deadline_iso(discovered_iso)
        categories = data_categories or ["identitas"]

        triage = classify_data_categories(
            categories,
            title=title,
            affected_subjects=int(affected_subjects),
            severity=severity,
        )
        linked_controls = ["uupdp-046-breach-notification", "uupdp-004-data-classification"]
        if any(k in title.lower() for k in ("retensi", "retention", "backup", "arsip")):
            linked_controls.append("uupdp-043-retention-deletion")

        with self._connect() as conn:
            inc_id = self._next_id(conn, "incidents", "INC")
            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, severity, affected_subjects, data_categories, status,
                    discovered_at, deadline_at, dpo_owner, incident_vector, mitigation_actions,
                    data_classification, specific_categories, linked_controls
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    title,
                    severity.upper(),
                    int(affected_subjects),
                    json.dumps(categories, ensure_ascii=False),
                    "TRIAGE",
                    discovered_iso,
                    deadline_iso,
                    dpo_owner,
                    incident_vector,
                    mitigation_actions,
                    triage["data_classification"],
                    json.dumps(triage["specific_categories_detected"], ensure_ascii=False),
                    json.dumps(linked_controls, ensure_ascii=False),
                ),
            )
            self._append_audit(
                conn,
                "INCIDENT",
                inc_id,
                "CREATED",
                actor,
                {
                    "title": title,
                    "severity": severity.upper(),
                    "data_classification": triage["data_classification"],
                    "specific_categories": triage["specific_categories_detected"],
                    "linked_controls": linked_controls,
                    "deadline_at": deadline_iso,
                },
                discovered_iso,
            )
        return self.get_incident(inc_id)  # type: ignore[return-value]

    def add_dsr(
        self,
        subject_ref: str,
        request_type: str = "deletion",
        channel: str = "portal",
        assignee: str = "PrivacyOps",
        received_at: str | None = None,
        data_categories: list[str] | None = None,
        notes: str = "",
        actor: str = "dpo-cli",
    ) -> dict[str, Any]:
        """Register a Pasal 5-13 Data Subject Request with 72h SLA and linked UU PDP controls."""
        canonical_type = normalize_dsr_type(request_type)
        received_dt = parse_iso_utc(received_at) if received_at else utc_now()
        received_iso = received_dt.isoformat()
        deadline_iso = compute_deadline_iso(received_iso)
        categories = data_categories or []

        spec = DSR_TYPE_SPECS[canonical_type]
        linked_controls = list(spec["controls"])
        if categories:
            triage = classify_data_categories(categories)
            if triage["is_specific_data"] and "uupdp-004-data-classification" not in linked_controls:
                linked_controls.append("uupdp-004-data-classification")

        with self._connect() as conn:
            dsr_id = self._next_id(conn, "dsr_requests", "DSR")
            conn.execute(
                """
                INSERT INTO dsr_requests (
                    id, subject_ref, request_type, channel, status,
                    received_at, deadline_at, assignee, data_categories, notes, linked_controls
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dsr_id,
                    subject_ref,
                    canonical_type,
                    channel,
                    "OPEN",
                    received_iso,
                    deadline_iso,
                    assignee,
                    json.dumps(categories, ensure_ascii=False),
                    notes,
                    json.dumps(linked_controls, ensure_ascii=False),
                ),
            )
            self._append_audit(
                conn,
                "DSR",
                dsr_id,
                "CREATED",
                actor,
                {
                    "subject_ref": subject_ref,
                    "request_type": canonical_type,
                    "pasal_reference": spec["pasal_reference"],
                    "linked_controls": linked_controls,
                    "deadline_at": deadline_iso,
                },
                received_iso,
            )
        return self.get_dsr(dsr_id)  # type: ignore[return-value]

    def update_status(
        self,
        entity_type: str,
        entity_id: str,
        new_status: str,
        actor: str = "dpo-cli",
        note: str = "",
    ) -> dict[str, Any]:
        """Update status of an INCIDENT or DSR and record an immutable SHA-256 audit entry."""
        etype = entity_type.upper()
        if etype not in {"INCIDENT", "DSR"}:
            raise ValueError("entity_type must be INCIDENT or DSR")

        normalized_status = new_status.upper()
        valid_statuses = VALID_INCIDENT_STATUSES if etype == "INCIDENT" else VALID_DSR_STATUSES
        if normalized_status not in valid_statuses:
            raise ValueError(
                f"Invalid status '{new_status}' for {etype}. Allowed: {', '.join(sorted(valid_statuses))}"
            )

        table = "incidents" if etype == "INCIDENT" else "dsr_requests"
        now_iso = utc_now().isoformat()
        with self._connect() as conn:
            existing = conn.execute(f"SELECT status FROM {table} WHERE id = ?", (entity_id,)).fetchone()  # noqa: S608
            if not existing:
                raise KeyError(f"{etype} {entity_id} not found")
            conn.execute(f"UPDATE {table} SET status = ? WHERE id = ?", (normalized_status, entity_id))  # noqa: S608
            self._append_audit(
                conn,
                etype,
                entity_id,
                "STATUS_CHANGED",
                actor,
                {"from": existing["status"], "to": normalized_status, "note": note},
                now_iso,
            )
        return (self.get_incident(entity_id) if etype == "INCIDENT" else self.get_dsr(entity_id))  # type: ignore[return-value]

    def _hydrate_incident(self, row: sqlite3.Row, now: datetime | None) -> dict[str, Any]:
        sla = compute_sla_status(row["deadline_at"], row["status"], CLOSED_INCIDENT_STATUSES, now=now)
        categories = json.loads(row["data_categories"])
        triage = classify_data_categories(
            categories,
            title=row["title"],
            affected_subjects=row["affected_subjects"],
            severity=row["severity"],
        )
        linked_ids = json.loads(row["linked_controls"]) if row["linked_controls"] else [
            "uupdp-046-breach-notification",
            "uupdp-004-data-classification",
        ]
        return {
            "id": row["id"],
            "title": row["title"],
            "severity": row["severity"],
            "affected_subjects": row["affected_subjects"],
            "data_categories": categories,
            "data_classification": row["data_classification"] or triage["data_classification"],
            "is_specific_data": triage["is_specific_data"],
            "specific_categories_detected": json.loads(row["specific_categories"])
            if row["specific_categories"]
            else triage["specific_categories_detected"],
            "requires_public_notice_assessment": triage["requires_public_notice_assessment"],
            "recommended_severity": triage["recommended_severity"],
            "incident_vector": row["incident_vector"],
            "mitigation_actions": row["mitigation_actions"],
            "status": row["status"],
            "discovered_at": row["discovered_at"],
            "discovered_at_utc": row["discovered_at"],
            "discovered_at_wib": to_wib_iso(row["discovered_at"]),
            "deadline_at": row["deadline_at"],
            "deadline_at_utc": row["deadline_at"],
            "deadline_at_wib": to_wib_iso(row["deadline_at"]),
            "dpo_owner": row["dpo_owner"],
            "linked_controls": linked_ids,
            "compliance_references": resolve_controls(linked_ids),
            **sla,
        }

    def _hydrate_dsr(self, row: sqlite3.Row, now: datetime | None) -> dict[str, Any]:
        sla = compute_sla_status(row["deadline_at"], row["status"], CLOSED_DSR_STATUSES, now=now)
        canonical_type = normalize_dsr_type(row["request_type"])
        spec = DSR_TYPE_SPECS[canonical_type]
        categories = json.loads(row["data_categories"]) if row["data_categories"] else []
        triage = classify_data_categories(categories) if categories else {
            "data_classification": "UMUM",
            "is_specific_data": False,
            "specific_categories_detected": [],
        }
        linked_ids = json.loads(row["linked_controls"]) if row["linked_controls"] else list(spec["controls"])
        return {
            "id": row["id"],
            "subject_ref": row["subject_ref"],
            "request_type": canonical_type,
            "request_label_id": spec["label_id"],
            "pasal_reference": spec["pasal_reference"],
            "channel": row["channel"],
            "status": row["status"],
            "received_at": row["received_at"],
            "received_at_utc": row["received_at"],
            "received_at_wib": to_wib_iso(row["received_at"]),
            "deadline_at": row["deadline_at"],
            "deadline_at_utc": row["deadline_at"],
            "deadline_at_wib": to_wib_iso(row["deadline_at"]),
            "assignee": row["assignee"],
            "data_categories": categories,
            "data_classification": triage["data_classification"],
            "notes": row["notes"],
            "linked_controls": linked_ids,
            "compliance_references": resolve_controls(linked_ids),
            **sla,
        }

    def get_incident(self, inc_id: str, now: datetime | None = None) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
        return self._hydrate_incident(row, now) if row else None

    def get_dsr(self, dsr_id: str, now: datetime | None = None) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM dsr_requests WHERE id = ?", (dsr_id,)).fetchone()
        return self._hydrate_dsr(row, now) if row else None

    def list_incidents(
        self,
        *,
        sla_state: str | None = None,
        classification: str | None = None,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM incidents ORDER BY deadline_at ASC").fetchall()
        items = [self._hydrate_incident(r, now) for r in rows]
        if sla_state:
            items = [i for i in items if i["sla_state"] == sla_state.upper()]
        if classification:
            items = [i for i in items if i["data_classification"] == classification.upper()]
        return items

    def list_dsr(
        self,
        *,
        request_type: str | None = None,
        sla_state: str | None = None,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM dsr_requests ORDER BY deadline_at ASC").fetchall()
        items = [self._hydrate_dsr(r, now) for r in rows]
        if request_type:
            canonical = normalize_dsr_type(request_type)
            items = [i for i in items if i["request_type"] == canonical]
        if sla_state:
            items = [i for i in items if i["sla_state"] == sla_state.upper()]
        return items

    def generate_notification_draft(
        self,
        inc_id: str,
        *,
        organization_name: str = "[Nama Pengendali Data Pribadi]",
        dpo_contact: str = "[Email / Telepon Resmi DPO]",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Generate an Indonesian Pasal 46 ayat (2) & (3) written breach notification draft."""
        incident = self.get_incident(inc_id, now=now)
        if not incident:
            raise KeyError(f"INCIDENT {inc_id} not found")
        return generate_breach_notification_draft(
            incident,
            organization_name=organization_name,
            dpo_contact=dpo_contact,
        )

    def list_audit_events(self, limit: int = 200) -> list[dict[str, Any]]:
        """Return ordered audit ledger entries for inspection."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC LIMIT ?", (int(limit),)).fetchall()
        return [
            {
                "seq": row["seq"],
                "entity_type": row["entity_type"],
                "entity_id": row["entity_id"],
                "action": row["action"],
                "actor": row["actor"],
                "details": json.loads(row["details_json"]),
                "created_at": row["created_at"],
                "created_at_wib": to_wib_iso(row["created_at"]),
                "prev_hash": row["prev_hash"],
                "event_hash": row["event_hash"],
            }
            for row in rows
        ]

    def verify_chain(self) -> dict[str, Any]:
        """Verify SHA-256 hash chain integrity across all audit events.

        Detects retroactive mutations, prev_hash breaks, and deleted rows (sequence gaps).
        """
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()

        expected_prev = GENESIS_HASH
        expected_seq = 1
        for idx, row in enumerate(rows, start=1):
            if row["seq"] != expected_seq:
                return {
                    "valid": False,
                    "events_checked": idx,
                    "broken_seq": expected_seq,
                    "reason": f"sequence gap detected (expected seq {expected_seq}, got {row['seq']})",
                }
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "events_checked": idx,
                    "broken_seq": row["seq"],
                    "reason": "prev_hash mismatch",
                }
            recomputed = compute_audit_hash(
                prev_hash=row["prev_hash"],
                entity_type=row["entity_type"],
                entity_id=row["entity_id"],
                action=row["action"],
                actor=row["actor"],
                details_json=row["details_json"],
                created_at=row["created_at"],
            )
            if recomputed != row["event_hash"]:
                return {
                    "valid": False,
                    "events_checked": idx,
                    "broken_seq": row["seq"],
                    "reason": "event_hash tampered",
                }
            expected_prev = row["event_hash"]
            expected_seq += 1

        return {"valid": True, "events_checked": len(rows), "head_hash": expected_prev}

    # Backward-compatible alias from v0.1.x
    verify_audit_chain = verify_chain

    def summary(self, now: datetime | None = None) -> dict[str, Any]:
        incidents = self.list_incidents(now=now)
        dsr_list = self.list_dsr(now=now)
        audit = self.verify_chain()
        catalog = load_compliance_catalog()
        all_items = incidents + dsr_list
        overdue_count = sum(1 for item in all_items if item["is_overdue"])
        sla_warning_count = sum(1 for item in all_items if item["sla_state"] == "SLA_WARNING")
        sla_breached_count = sum(1 for item in all_items if item["sla_state"] == "SLA_BREACHED")
        critical_count = sum(1 for item in all_items if item["sla_band"] == "CRITICAL_LT_6H")
        return {
            "total_incidents": len(incidents),
            "total_dsr": len(dsr_list),
            "overdue_count": overdue_count,
            "sla_warning_count": sla_warning_count,
            "sla_breached_count": sla_breached_count,
            "critical_lt_6h_count": critical_count,
            "audit_chain_valid": audit["valid"],
            "audit_events": audit["events_checked"],
            "compliance_catalog_source": catalog["source"],
            "compliance_catalog_version": catalog["catalog_version"],
            "disclaimer": LEGAL_DISCLAIMER,
            "incidents": incidents,
            "dsr_requests": dsr_list,
        }

    def export_markdown_report(self, now: datetime | None = None) -> str:
        """Render an audit-ready Markdown compliance summary for DPO & regulator reporting."""
        data = self.summary(now=now)
        lines = [
            "# Laporan Kepatuhan SLA 3x24 Jam (UU PDP & PP 33/2026)",
            "",
            f"> **Disclaimer**: {LEGAL_DISCLAIMER}",
            "",
            f"- **Katalog Referensi**: `{data['compliance_catalog_source']}` v`{data['compliance_catalog_version']}`",
            f"- **Total Insiden**: {data['total_incidents']}",
            f"- **Total Permintaan Subjek Data (DSR)**: {data['total_dsr']}",
            f"- **Peringatan SLA (<12 Jam / `SLA_WARNING`)**: {data['sla_warning_count']}",
            f"- **Melewati Tenggat (>72 Jam / `SLA_BREACHED`)**: {data['sla_breached_count']}",
            f"- **Integritas Jejak Audit (SHA-256)**: {'VALID' if data['audit_chain_valid'] else 'TERKOMPROMI'} ({data['audit_events']} event)",
            "",
            "## Daftar Insiden Kebocoran Data (SLA 72 Jam — Pasal 46 UU PDP)",
            "",
            "| ID | Judul | Klasifikasi | Status | SLA State | Sisa Jam | Tenggat WIB | Tenggat UTC |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for inc in data["incidents"]:
            lines.append(
                f"| {inc['id']} | {inc['title']} | {inc['data_classification']} | {inc['status']} | "
                f"{inc['sla_state']} | {inc['hours_remaining']} | {inc['deadline_at_wib']} | {inc['deadline_at_utc']} |"
            )

        lines.extend(
            [
                "",
                "## Daftar Permintaan Subjek Data / DSR (Pasal 5–13 UU PDP)",
                "",
                "| ID | Subjek | Jenis | Dasar Pasal | Status | SLA State | Sisa Jam | Tenggat WIB |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for dsr in data["dsr_requests"]:
            lines.append(
                f"| {dsr['id']} | {dsr['subject_ref']} | {dsr['request_type']} | {dsr['pasal_reference']} | "
                f"{dsr['status']} | {dsr['sla_state']} | {dsr['hours_remaining']} | {dsr['deadline_at_wib']} |"
            )
        lines.append("")
        return "\n".join(lines)

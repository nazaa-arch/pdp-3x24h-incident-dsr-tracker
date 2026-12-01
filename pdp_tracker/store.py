"""SQLite persistence and hash-chained audit trail for incidents and DSR cases."""

from contextlib import contextmanager
from datetime import datetime
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterator, List, Optional

from .models import (
    CLOSED_DSR_STATUSES,
    CLOSED_INCIDENT_STATUSES,
    compute_audit_hash,
    compute_deadline_iso,
    compute_sla_status,
    utc_now,
)

GENESIS_HASH = "0" * 64


class PDPTrackerStore:
    """SQLite-backed compliance tracker enforcing 3x24h deadlines and immutable audit chains."""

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
                    dpo_owner TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dsr_requests (
                    id TEXT PRIMARY KEY,
                    subject_ref TEXT NOT NULL,
                    request_type TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    status TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    deadline_at TEXT NOT NULL,
                    assignee TEXT NOT NULL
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

    def _append_audit(
        self,
        conn: sqlite3.Connection,
        entity_type: str,
        entity_id: str,
        action: str,
        actor: str,
        details: Dict[str, Any],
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
        data_categories: Optional[List[str]] = None,
        dpo_owner: str = "DPO",
        discovered_at: Optional[str] = None,
        actor: str = "dpo-cli",
    ) -> Dict[str, Any]:
        """Register a personal data breach incident with a 72-hour notification deadline."""
        discovered = discovered_at or utc_now().isoformat()
        deadline = compute_deadline_iso(discovered)
        categories = data_categories or ["identitas"]
        with self._connect() as conn:
            inc_id = self._next_id(conn, "incidents", "INC")
            conn.execute(
                """
                INSERT INTO incidents (id, title, severity, affected_subjects, data_categories, status, discovered_at, deadline_at, dpo_owner)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    title,
                    severity.upper(),
                    int(affected_subjects),
                    json.dumps(categories, ensure_ascii=False),
                    "TRIAGE",
                    discovered,
                    deadline,
                    dpo_owner,
                ),
            )
            self._append_audit(
                conn,
                "INCIDENT",
                inc_id,
                "CREATED",
                actor,
                {"title": title, "severity": severity.upper(), "deadline_at": deadline},
                discovered,
            )
        return self.get_incident(inc_id)  # type: ignore[return-value]

    def add_dsr(
        self,
        subject_ref: str,
        request_type: str = "ERASURE",
        channel: str = "portal",
        assignee: str = "PrivacyOps",
        received_at: Optional[str] = None,
        actor: str = "dpo-cli",
    ) -> Dict[str, Any]:
        """Register a Data Subject Request (Access, Rectification, Erasure, Portability) with 72h SLA."""
        received = received_at or utc_now().isoformat()
        deadline = compute_deadline_iso(received)
        with self._connect() as conn:
            dsr_id = self._next_id(conn, "dsr_requests", "DSR")
            conn.execute(
                """
                INSERT INTO dsr_requests (id, subject_ref, request_type, channel, status, received_at, deadline_at, assignee)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (dsr_id, subject_ref, request_type.upper(), channel, "OPEN", received, deadline, assignee),
            )
            self._append_audit(
                conn,
                "DSR",
                dsr_id,
                "CREATED",
                actor,
                {"subject_ref": subject_ref, "request_type": request_type.upper(), "deadline_at": deadline},
                received,
            )
        return self.get_dsr(dsr_id)  # type: ignore[return-value]

    def update_status(
        self,
        entity_type: str,
        entity_id: str,
        new_status: str,
        actor: str = "dpo-cli",
        note: str = "",
    ) -> Dict[str, Any]:
        """Update status of an INCIDENT or DSR and record an immutable audit entry."""
        etype = entity_type.upper()
        table = "incidents" if etype == "INCIDENT" else "dsr_requests"
        if etype not in {"INCIDENT", "DSR"}:
            raise ValueError("entity_type must be INCIDENT or DSR")

        now_iso = utc_now().isoformat()
        with self._connect() as conn:
            existing = conn.execute(f"SELECT status FROM {table} WHERE id = ?", (entity_id,)).fetchone()  # noqa: S608
            if not existing:
                raise KeyError(f"{etype} {entity_id} not found")
            conn.execute(f"UPDATE {table} SET status = ? WHERE id = ?", (new_status.upper(), entity_id))  # noqa: S608
            self._append_audit(
                conn,
                etype,
                entity_id,
                "STATUS_CHANGED",
                actor,
                {"from": existing["status"], "to": new_status.upper(), "note": note},
                now_iso,
            )
        return (self.get_incident(entity_id) if etype == "INCIDENT" else self.get_dsr(entity_id))  # type: ignore[return-value]

    def _hydrate_incident(self, row: sqlite3.Row, now: Optional[datetime]) -> Dict[str, Any]:
        sla = compute_sla_status(row["deadline_at"], row["status"], CLOSED_INCIDENT_STATUSES, now=now)
        return {
            "id": row["id"],
            "title": row["title"],
            "severity": row["severity"],
            "affected_subjects": row["affected_subjects"],
            "data_categories": json.loads(row["data_categories"]),
            "status": row["status"],
            "discovered_at": row["discovered_at"],
            "deadline_at": row["deadline_at"],
            "dpo_owner": row["dpo_owner"],
            **sla,
        }

    def _hydrate_dsr(self, row: sqlite3.Row, now: Optional[datetime]) -> Dict[str, Any]:
        sla = compute_sla_status(row["deadline_at"], row["status"], CLOSED_DSR_STATUSES, now=now)
        return {
            "id": row["id"],
            "subject_ref": row["subject_ref"],
            "request_type": row["request_type"],
            "channel": row["channel"],
            "status": row["status"],
            "received_at": row["received_at"],
            "deadline_at": row["deadline_at"],
            "assignee": row["assignee"],
            **sla,
        }

    def get_incident(self, inc_id: str, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
        return self._hydrate_incident(row, now) if row else None

    def get_dsr(self, dsr_id: str, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM dsr_requests WHERE id = ?", (dsr_id,)).fetchone()
        return self._hydrate_dsr(row, now) if row else None

    def list_incidents(self, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM incidents ORDER BY deadline_at ASC").fetchall()
        return [self._hydrate_incident(r, now) for r in rows]

    def list_dsr(self, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM dsr_requests ORDER BY deadline_at ASC").fetchall()
        return [self._hydrate_dsr(r, now) for r in rows]

    def verify_audit_chain(self) -> Dict[str, Any]:
        """Verify SHA-256 hash chain integrity across all audit events."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()

        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {"valid": False, "events_checked": row["seq"], "broken_seq": row["seq"], "reason": "prev_hash mismatch"}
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
                return {"valid": False, "events_checked": row["seq"], "broken_seq": row["seq"], "reason": "event_hash tampered"}
            expected_prev = row["event_hash"]

        return {"valid": True, "events_checked": len(rows), "head_hash": expected_prev}

    def summary(self, now: Optional[datetime] = None) -> Dict[str, Any]:
        incidents = self.list_incidents(now=now)
        dsr_list = self.list_dsr(now=now)
        audit = self.verify_audit_chain()
        overdue_count = sum(1 for item in incidents + dsr_list if item["is_overdue"])
        critical_count = sum(1 for item in incidents + dsr_list if item["sla_band"] == "CRITICAL_LT_6H")
        return {
            "total_incidents": len(incidents),
            "total_dsr": len(dsr_list),
            "overdue_count": overdue_count,
            "critical_lt_6h_count": critical_count,
            "audit_chain_valid": audit["valid"],
            "audit_events": audit["events_checked"],
            "incidents": incidents,
            "dsr_requests": dsr_list,
        }

    def export_markdown_report(self, now: Optional[datetime] = None) -> str:
        """Render an audit-ready Markdown compliance summary for DPO & regulator reporting."""
        data = self.summary(now=now)
        lines = [
            "# Laporan Kepatuhan SLA 3x24 Jam (UU PDP & PP 33/2026)",
            "",
            f"- **Total Insiden**: {data['total_incidents']}",
            f"- **Total Permintaan Subjek Data (DSR)**: {data['total_dsr']}",
            f"- **Kasus Melewati Tenggat (OVERDUE)**: {data['overdue_count']}",
            f"- **Integritas Jejak Audit (SHA-256)**: {'VALID' if data['audit_chain_valid'] else 'TERKOMPROMI'} ({data['audit_events']} event)",
            "",
            "## Daftar Insiden Kebocoran Data (SLA 72 Jam)",
            "",
            "| ID | Judul | Status | Band SLA | Sisa Jam | Tenggat UTC |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for inc in data["incidents"]:
            lines.append(
                f"| {inc['id']} | {inc['title']} | {inc['status']} | {inc['sla_band']} | {inc['hours_remaining']} | {inc['deadline_at']} |"
            )

        lines.extend(
            [
                "",
                "## Daftar Permintaan Subjek Data / DSR (SLA 72 Jam)",
                "",
                "| ID | Subjek | Jenis | Status | Band SLA | Sisa Jam | Tenggat UTC |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for dsr in data["dsr_requests"]:
            lines.append(
                f"| {dsr['id']} | {dsr['subject_ref']} | {dsr['request_type']} | {dsr['status']} | {dsr['sla_band']} | {dsr['hours_remaining']} | {dsr['deadline_at']} |"
            )
        lines.append("")
        return "\n".join(lines)

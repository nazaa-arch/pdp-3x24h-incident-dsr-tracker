"""SLA deadline calculations (3x24h / 72h) and audit hash helpers for UU PDP & PP 33/2026."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
from typing import Any, Dict, Optional

SLA_HOURS = 72
CLOSED_INCIDENT_STATUSES = {"NOTIFIED_ALL", "CLOSED"}
CLOSED_DSR_STATUSES = {"FULFILLED", "REJECTED_WITH_BASIS", "CLOSED"}


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def parse_iso_utc(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp into timezone-aware UTC datetime."""
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_deadline_iso(created_at_iso: str, hours: int = SLA_HOURS) -> str:
    """Return ISO-8601 UTC deadline 72 hours (3x24h) after discovery/receipt."""
    return (parse_iso_utc(created_at_iso) + timedelta(hours=hours)).isoformat()


def compute_sla_status(
    deadline_iso: str,
    status: str,
    closed_statuses: set[str],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Evaluate remaining SLA hours and urgency band for an incident or DSR."""
    if status in closed_statuses:
        return {"sla_band": "CLOSED", "hours_remaining": 0.0, "is_overdue": False}

    ref = now or utc_now()
    deadline = parse_iso_utc(deadline_iso)
    hours_remaining = round((deadline - ref).total_seconds() / 3600.0, 2)

    if hours_remaining < 0:
        band = "OVERDUE"
    elif hours_remaining <= 6:
        band = "CRITICAL_LT_6H"
    elif hours_remaining <= 24:
        band = "WARNING_LT_24H"
    else:
        band = "ON_TRACK"

    return {
        "sla_band": band,
        "hours_remaining": hours_remaining,
        "is_overdue": hours_remaining < 0,
    }


def compute_audit_hash(
    prev_hash: str,
    entity_type: str,
    entity_id: str,
    action: str,
    actor: str,
    details_json: str,
    created_at: str,
) -> str:
    """Compute deterministic SHA-256 hash chaining each compliance event to its predecessor."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "action": action,
            "actor": actor,
            "details_json": details_json,
            "created_at": created_at,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

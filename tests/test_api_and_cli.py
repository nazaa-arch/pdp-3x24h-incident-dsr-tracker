"""Tests for FastAPI endpoints (/health, /v1/*, legacy /api/*) and CLI subcommands."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from pdp_tracker.api import create_app
from pdp_tracker.cli import main
from pdp_tracker.store import PDPTrackerStore


def test_fastapi_v1_and_legacy_endpoints(tmp_path: Path) -> None:
    store = PDPTrackerStore(tmp_path / "api.db")
    app = create_app(store=store)
    client = TestClient(app)

    # /health
    health = client.get("/health")
    assert health.status_code == 200
    hdata = health.json()
    assert hdata["status"] == "ok"
    assert hdata["audit_chain_valid"] is True
    assert "bukan nasihat hukum" in hdata["disclaimer"].lower()

    # /v1/compliance/catalog
    cat_resp = client.get("/v1/compliance/catalog")
    assert cat_resp.status_code == 200
    cat = cat_resp.json()
    assert "uupdp-046-breach-notification" in cat["core_controls"]
    assert "uupdp-006-data-subject-rights" in cat["core_controls"]
    assert "uupdp-043-retention-deletion" in cat["core_controls"]
    assert "uupdp-004-data-classification" in cat["core_controls"]

    # POST /v1/incidents (biometric CCTV synthetic case)
    inc_resp = client.post(
        "/v1/incidents",
        json={
            "title": "Kebocoran frame CCTV biometrik lobi",
            "severity": "HIGH",
            "affected_subjects": 180,
            "data_categories": ["biometrik", "cctv", "wajah"],
            "incident_vector": "Port RTSP kamera tidak terenkripsi di VLAN tamu.",
            "mitigation_actions": "Isolasi VLAN dan aktifkan TLS+auth pada NVR.",
        },
    )
    assert inc_resp.status_code == 201
    inc = inc_resp.json()
    assert inc["id"] == "INC-0001"
    assert inc["data_classification"] == "SPESIFIK"

    # GET /v1/incidents & notification-draft
    list_inc = client.get("/v1/incidents?classification=SPESIFIK")
    assert list_inc.status_code == 200
    assert list_inc.json()["count"] == 1

    draft_resp = client.get(f"/v1/incidents/{inc['id']}/notification-draft")
    assert draft_resp.status_code == 200
    assert "Pasal 46 ayat (2)" in draft_resp.json()["markdown"]

    # PATCH /v1/incidents/{id}/status
    upd_inc = client.patch(
        f"/v1/incidents/{inc['id']}/status",
        json={"status": "CONTAINED", "note": "VLAN diisolasi"},
    )
    assert upd_inc.status_code == 200
    assert upd_inc.json()["status"] == "CONTAINED"

    # POST /v1/dsr
    dsr_resp = client.post(
        "/v1/dsr",
        json={
            "subject_ref": "pelamar-sintetis-042",
            "request_type": "objection_automated",
            "channel": "email",
            "data_categories": ["rekrutmen"],
        },
    )
    assert dsr_resp.status_code == 201
    dsr = dsr_resp.json()
    assert dsr["id"] == "DSR-0001"
    assert dsr["pasal_reference"] == "Pasal 10 UU PDP"

    # GET /v1/dsr & PATCH status
    assert client.get("/v1/dsr?request_type=objection_automated").json()["count"] == 1
    assert (
        client.patch(
            f"/v1/dsr/{dsr['id']}/status",
            json={"status": "FULFILLED", "note": "Review manual oleh HR selesai"},
        ).status_code
        == 200
    )

    # /v1/audit/verify & /v1/audit/events
    verify = client.get("/v1/audit/verify")
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
    assert verify.json()["events_checked"] == 4

    events = client.get("/v1/audit/events")
    assert events.status_code == 200
    assert events.json()["count"] == 4

    # Legacy /api/summary compatibility
    legacy = client.get("/api/summary")
    assert legacy.status_code == 200
    assert legacy.json()["total_incidents"] == 1
    assert legacy.json()["total_dsr"] == 1

    # Error handling
    assert client.get("/v1/incidents/INC-9999").status_code == 404
    assert (
        client.post("/v1/dsr", json={"subject_ref": "x", "request_type": "invalid_type"}).status_code
        == 422
    )


def test_cli_full_workflow(tmp_path: Path, capsys: object) -> None:
    db_path = tmp_path / "cli_v2.db"
    notice_md = tmp_path / "notice.md"
    report_md = tmp_path / "report.md"

    assert (
        main(
            [
                "--db",
                str(db_path),
                "add-incident",
                "--title",
                "Kebocoran data biometrik absensi",
                "--severity",
                "CRITICAL",
                "--affected",
                "95",
                "--categories",
                "biometrik,sidik jari",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--db",
                str(db_path),
                "add-dsr",
                "--subject",
                "subjek-007",
                "--type",
                "consent_withdrawal",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--db",
                str(db_path),
                "generate-notice",
                "--id",
                "INC-0001",
                "--format",
                "md",
                "--out",
                str(notice_md),
            ]
        )
        == 0
    )
    assert "Pasal 46" in notice_md.read_text(encoding="utf-8")

    assert main(["--db", str(db_path), "verify-audit"]) == 0
    assert main(["--db", str(db_path), "catalog"]) == 0
    assert (
        main(
            [
                "--db",
                str(db_path),
                "export-report",
                "--format",
                "md",
                "--out",
                str(report_md),
            ]
        )
        == 0
    )
    text = report_md.read_text(encoding="utf-8")
    assert "INC-0001" in text
    assert "DSR-0001" in text
    assert "SPESIFIK" in text

    # JSON export also valid
    assert main(["--db", str(db_path), "export-report", "--format", "json"]) == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    parsed = json.loads(out.strip().split("\n\n")[-1] if "\n\n" in out else out[out.rfind('{\n  "total_incidents"'):])
    assert parsed["total_incidents"] == 1

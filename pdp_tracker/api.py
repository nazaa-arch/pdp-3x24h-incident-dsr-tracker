"""FastAPI application for the PDP 3x24h Incident & DSR Tracker (UU PDP & PP 33/2026)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from . import __version__
from .compliance import LEGAL_DISCLAIMER, load_compliance_catalog
from .store import PDPTrackerStore


class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, description="Ringkasan insiden kebocoran data.")
    severity: str = Field(default="HIGH", description="LOW, MEDIUM, HIGH, atau CRITICAL.")
    affected_subjects: int = Field(default=0, ge=0, description="Perkiraan jumlah subjek terdampak.")
    data_categories: list[str] | None = Field(
        default=None,
        description="Kategori data terdampak (mis. biometric_cctv, keuangan, email, rekrutmen).",
    )
    dpo_owner: str = Field(default="DPO", description="Penanggung jawab DPO / Privacy Ops.")
    discovered_at: str | None = Field(
        default=None,
        description="Timestamp penemuan ISO-8601 (UTC atau +07:00 WIB). Default: waktu sekarang.",
    )
    incident_vector: str = Field(default="", description="Kronologi singkat / vektor kebocoran.")
    mitigation_actions: str = Field(default="", description="Langkah penanganan & pemulihan.")
    actor: str = Field(default="api-client", description="Aktor pencatat di jejak audit.")


class DSRCreateRequest(BaseModel):
    subject_ref: str = Field(..., min_length=1, description="Referensi pseudonim/ID subjek data.")
    request_type: str = Field(
        default="deletion",
        description=(
            "Jenis hak Pasal 5-13: access, rectification, deletion, restriction, "
            "objection_automated, portability, consent_withdrawal."
        ),
    )
    channel: str = Field(default="portal", description="Kanal masuk permintaan (portal, email, dpo).")
    assignee: str = Field(default="PrivacyOps", description="Tim/petugas pelaksana.")
    received_at: str | None = Field(
        default=None,
        description="Timestamp penerimaan ISO-8601 (UTC atau +07:00 WIB). Default: waktu sekarang.",
    )
    data_categories: list[str] | None = Field(default=None, description="Kategori data terkait.")
    notes: str = Field(default="", description="Catatan tambahan permintaan.")
    actor: str = Field(default="api-client", description="Aktor pencatat di jejak audit.")


class StatusUpdateRequest(BaseModel):
    status: str = Field(..., min_length=1, description="Status baru sesuai lifecycle.")
    note: str = Field(default="", description="Catatan perubahan status.")
    actor: str = Field(default="api-client", description="Aktor pencatat di jejak audit.")


def create_app(store: PDPTrackerStore | None = None, db_path: str | Path = "pdp_tracker.db") -> FastAPI:
    """Create and configure the FastAPI application."""
    tracker = store or PDPTrackerStore(db_path)

    app = FastAPI(
        title="PDP 3x24h Incident & DSR Tracker API",
        version=__version__,
        description=(
            "Compliance tracking API for Indonesia UU PDP (UU No. 27/2022) & PP No. 33 Tahun 2026: "
            "3x24h breach SLA engine, Pasal 46 notification drafts, Pasal 5-13 DSR lifecycle, "
            "and SHA-256 tamper-evident audit logs. "
            f"{LEGAL_DISCLAIMER}"
        ),
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/health")
    def health() -> dict[str, Any]:
        audit = tracker.verify_chain()
        catalog = load_compliance_catalog()
        return {
            "status": "ok" if audit["valid"] else "degraded",
            "version": __version__,
            "audit_chain_valid": audit["valid"],
            "audit_events": audit["events_checked"],
            "compliance_catalog": {
                "source": catalog["source"],
                "version": catalog["catalog_version"],
                "uupdp_mcp_installed": catalog["uupdp_mcp_installed"],
            },
            "disclaimer": LEGAL_DISCLAIMER,
        }

    # --- v1 Incidents ---
    @app.get("/v1/incidents")
    def list_incidents(
        sla_state: str | None = Query(default=None),
        classification: str | None = Query(default=None),
    ) -> dict[str, Any]:
        items = tracker.list_incidents(sla_state=sla_state, classification=classification)
        return {"count": len(items), "incidents": items}

    @app.post("/v1/incidents", status_code=201)
    def create_incident(payload: IncidentCreateRequest) -> dict[str, Any]:
        try:
            return tracker.add_incident(
                title=payload.title.strip(),
                severity=payload.severity,
                affected_subjects=payload.affected_subjects,
                data_categories=payload.data_categories,
                dpo_owner=payload.dpo_owner,
                discovered_at=payload.discovered_at,
                incident_vector=payload.incident_vector,
                mitigation_actions=payload.mitigation_actions,
                actor=payload.actor,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/v1/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict[str, Any]:
        item = tracker.get_incident(incident_id)
        if not item:
            raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
        return item

    @app.patch("/v1/incidents/{incident_id}/status")
    def update_incident_status(incident_id: str, payload: StatusUpdateRequest) -> dict[str, Any]:
        try:
            return tracker.update_status(
                "INCIDENT",
                incident_id,
                payload.status,
                actor=payload.actor,
                note=payload.note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/v1/incidents/{incident_id}/notification-draft")
    def get_incident_notification_draft(
        incident_id: str,
        organization_name: str = Query(default="[Nama Pengendali Data Pribadi]"),
        dpo_contact: str = Query(default="[Email / Telepon Resmi DPO]"),
    ) -> dict[str, Any]:
        try:
            return tracker.generate_notification_draft(
                incident_id,
                organization_name=organization_name,
                dpo_contact=dpo_contact,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- v1 DSR (Pasal 5-13) ---
    @app.get("/v1/dsr")
    def list_dsr(
        request_type: str | None = Query(default=None),
        sla_state: str | None = Query(default=None),
    ) -> dict[str, Any]:
        try:
            items = tracker.list_dsr(request_type=request_type, sla_state=sla_state)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"count": len(items), "dsr_requests": items}

    @app.post("/v1/dsr", status_code=201)
    def create_dsr(payload: DSRCreateRequest) -> dict[str, Any]:
        try:
            return tracker.add_dsr(
                subject_ref=payload.subject_ref.strip(),
                request_type=payload.request_type,
                channel=payload.channel,
                assignee=payload.assignee,
                received_at=payload.received_at,
                data_categories=payload.data_categories,
                notes=payload.notes,
                actor=payload.actor,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/v1/dsr/{dsr_id}")
    def get_dsr(dsr_id: str) -> dict[str, Any]:
        item = tracker.get_dsr(dsr_id)
        if not item:
            raise HTTPException(status_code=404, detail=f"DSR {dsr_id} not found")
        return item

    @app.patch("/v1/dsr/{dsr_id}/status")
    def update_dsr_status(dsr_id: str, payload: StatusUpdateRequest) -> dict[str, Any]:
        try:
            return tracker.update_status(
                "DSR",
                dsr_id,
                payload.status,
                actor=payload.actor,
                note=payload.note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    # --- v1 Audit & Compliance Catalog ---
    @app.get("/v1/audit/verify")
    def verify_audit() -> dict[str, Any]:
        return tracker.verify_chain()

    @app.get("/v1/audit/events")
    def audit_events(limit: int = Query(default=200, ge=1, le=2000)) -> dict[str, Any]:
        events = tracker.list_audit_events(limit=limit)
        return {"count": len(events), "events": events}

    @app.get("/v1/compliance/catalog")
    def compliance_catalog() -> dict[str, Any]:
        return load_compliance_catalog()

    # --- Legacy /api/* compatibility routes for web/ Next.js dashboard ---
    @app.get("/api/summary")
    def legacy_summary() -> dict[str, Any]:
        return tracker.summary()

    @app.get("/api/incidents")
    def legacy_list_incidents() -> dict[str, Any]:
        return {"incidents": tracker.list_incidents()}

    @app.post("/api/incidents", status_code=201)
    def legacy_create_incident(payload: IncidentCreateRequest) -> dict[str, Any]:
        return create_incident(payload)

    @app.get("/api/dsr")
    def legacy_list_dsr() -> dict[str, Any]:
        return {"dsr_requests": tracker.list_dsr()}

    @app.post("/api/dsr", status_code=201)
    def legacy_create_dsr(payload: DSRCreateRequest) -> dict[str, Any]:
        return create_dsr(payload)

    @app.get("/api/audit/verify")
    def legacy_verify_audit() -> dict[str, Any]:
        return tracker.verify_chain()

    return app


app = create_app()

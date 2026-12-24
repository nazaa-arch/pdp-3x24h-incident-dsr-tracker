"""Command-line interface for PDP 3x24h Incident & DSR Tracker (UU PDP & PP 33/2026)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .api import create_app
from .compliance import load_compliance_catalog
from .models import DSR_TYPE_SPECS
from .store import PDPTrackerStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pdp-tracker",
        description=(
            "Pelacak tenggat 3x24 jam insiden kebocoran data (Pasal 46) & hak subjek data "
            "(Pasal 5-13) sesuai UU PDP (UU No. 27/2022) & PP 33/2026."
        ),
    )
    parser.add_argument("--db", default="pdp_tracker.db", help="Path file database SQLite.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inc = sub.add_parser("add-incident", help="Catat insiden kebocoran data (SLA 72 jam).")
    p_inc.add_argument("--title", required=True)
    p_inc.add_argument("--severity", default="HIGH")
    p_inc.add_argument("--affected", type=int, default=0)
    p_inc.add_argument(
        "--categories",
        default="",
        help="Daftar kategori data dipisahkan koma (mis. biometric_cctv,wajah,rekrutmen).",
    )
    p_inc.add_argument("--discovered-at", default=None, help="Timestamp ISO-8601 (UTC atau +07:00 WIB).")
    p_inc.add_argument("--vector", default="", help="Kronologi singkat / vektor kebocoran.")
    p_inc.add_argument("--mitigation", default="", help="Upaya penanganan dan pemulihan.")
    p_inc.add_argument("--dpo-owner", default="DPO")

    p_dsr = sub.add_parser("add-dsr", help="Catat permintaan hak subjek data (Pasal 5-13, SLA 72 jam).")
    p_dsr.add_argument("--subject", required=True)
    p_dsr.add_argument(
        "--type",
        default="deletion",
        dest="req_type",
        help=f"Jenis DSR ({', '.join(sorted(DSR_TYPE_SPECS.keys()))}; alias: ERASURE).",
    )
    p_dsr.add_argument("--channel", default="portal")
    p_dsr.add_argument("--assignee", default="PrivacyOps")
    p_dsr.add_argument("--received-at", default=None)
    p_dsr.add_argument("--categories", default="", help="Kategori data terkait (dipisahkan koma).")
    p_dsr.add_argument("--notes", default="")

    p_upd = sub.add_parser("update-status", help="Perbarui status insiden atau DSR.")
    p_upd.add_argument("--entity-type", choices=["INCIDENT", "DSR"], required=True)
    p_upd.add_argument("--id", required=True, dest="entity_id")
    p_upd.add_argument("--status", required=True)
    p_upd.add_argument("--note", default="")
    p_upd.add_argument("--actor", default="dpo-cli")

    p_notice = sub.add_parser(
        "generate-notice",
        help="Hasilkan draf pemberitahuan tertulis Pasal 46 ayat (2) & (3) UU PDP.",
    )
    p_notice.add_argument("--id", required=True, dest="incident_id")
    p_notice.add_argument("--org", default="[Nama Pengendali Data Pribadi]")
    p_notice.add_argument("--dpo-contact", default="[Email / Telepon Resmi DPO]")
    p_notice.add_argument("--format", choices=["md", "json"], default="md")
    p_notice.add_argument("--out", help="Tulis output ke file.")

    sub.add_parser("verify-audit", help="Verifikasi rantai hash SHA-256 jejak audit.")
    sub.add_parser("catalog", help="Tampilkan katalog kontrol uupdp-mcp-skill & disclaimer.")

    p_exp = sub.add_parser("export-report", help="Ekspor laporan kepatuhan Markdown atau JSON.")
    p_exp.add_argument("--format", choices=["md", "json"], default="md")
    p_exp.add_argument("--out", help="Tulis output ke file.")

    p_srv = sub.add_parser("serve", help="Jalankan FastAPI REST API server (uvicorn).")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8082)

    args = parser.parse_args(argv)
    store = PDPTrackerStore(args.db)

    if args.command == "add-incident":
        categories = [c.strip() for c in args.categories.split(",") if c.strip()] or None
        result = store.add_incident(
            title=args.title,
            severity=args.severity,
            affected_subjects=args.affected,
            data_categories=categories,
            dpo_owner=args.dpo_owner,
            discovered_at=args.discovered_at,
            incident_vector=args.vector,
            mitigation_actions=args.mitigation,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.command == "add-dsr":
        categories = [c.strip() for c in args.categories.split(",") if c.strip()] or None
        result = store.add_dsr(
            subject_ref=args.subject,
            request_type=args.req_type,
            channel=args.channel,
            assignee=args.assignee,
            received_at=args.received_at,
            data_categories=categories,
            notes=args.notes,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.command == "update-status":
        result = store.update_status(
            args.entity_type,
            args.entity_id,
            args.status,
            actor=args.actor,
            note=args.note,
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.command == "generate-notice":
        draft = store.generate_notification_draft(
            args.incident_id,
            organization_name=args.org,
            dpo_contact=args.dpo_contact,
        )
        content = draft["markdown"] if args.format == "md" else json.dumps(draft, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(content, encoding="utf-8")
        else:
            print(content)
        return 0

    if args.command == "verify-audit":
        res = store.verify_chain()
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 2

    if args.command == "catalog":
        print(json.dumps(load_compliance_catalog(), indent=2, ensure_ascii=False))
        return 0

    if args.command == "export-report":
        content = (
            store.export_markdown_report()
            if args.format == "md"
            else json.dumps(store.summary(), indent=2, ensure_ascii=False)
        )
        if args.out:
            Path(args.out).write_text(content, encoding="utf-8")
        else:
            print(content)
        return 0

    import uvicorn

    app = create_app(store=store)
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())

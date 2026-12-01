"""Command-line interface for PDP 3x24h Incident & DSR Tracker."""

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

from .server import create_server
from .store import PDPTrackerStore


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pdp-tracker",
        description="Pelacak tenggat 3x24 jam insiden & hak subjek data (UU PDP & PP 33/2026).",
    )
    parser.add_argument("--db", default="pdp_tracker.db", help="Path file database SQLite.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inc = sub.add_parser("add-incident", help="Catat insiden kebocoran data (SLA 72 jam).")
    p_inc.add_argument("--title", required=True)
    p_inc.add_argument("--severity", default="HIGH")
    p_inc.add_argument("--affected", type=int, default=0)

    p_dsr = sub.add_parser("add-dsr", help="Catat permintaan hak subjek data (SLA 72 jam).")
    p_dsr.add_argument("--subject", required=True)
    p_dsr.add_argument("--type", default="ERASURE", dest="req_type")

    p_upd = sub.add_parser("update-status", help="Perbarui status insiden atau DSR.")
    p_upd.add_argument("--entity-type", choices=["INCIDENT", "DSR"], required=True)
    p_upd.add_argument("--id", required=True, dest="entity_id")
    p_upd.add_argument("--status", required=True)
    p_upd.add_argument("--note", default="")

    sub.add_parser("verify-audit", help="Verifikasi rantai hash SHA-256 jejak audit.")

    p_exp = sub.add_parser("export-report", help="Ekspor laporan kepatuhan Markdown atau JSON.")
    p_exp.add_argument("--format", choices=["md", "json"], default="md")
    p_exp.add_argument("--out", help="Tulis output ke file.")

    p_srv = sub.add_parser("serve", help="Jalankan REST API server untuk dashboard Next.js.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8082)

    args = parser.parse_args(argv)
    store = PDPTrackerStore(args.db)

    if args.command == "add-incident":
        print(json.dumps(store.add_incident(args.title, args.severity, args.affected), indent=2, ensure_ascii=False))
        return 0
    if args.command == "add-dsr":
        print(json.dumps(store.add_dsr(args.subject, args.req_type), indent=2, ensure_ascii=False))
        return 0
    if args.command == "update-status":
        print(
            json.dumps(
                store.update_status(args.entity_type, args.entity_id, args.status, note=args.note),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if args.command == "verify-audit":
        res = store.verify_audit_chain()
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 2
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

    server = create_server(host=args.host, port=args.port, store=store)
    print(f"PDP 3x24h Tracker API listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())

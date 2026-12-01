"""Unit tests for PDP 3x24h Incident & DSR Tracker SLA, hash-chain audit, CLI, and REST API."""

from datetime import datetime, timedelta, timezone
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from pdp_tracker.cli import main
from pdp_tracker.server import create_server
from pdp_tracker.store import PDPTrackerStore


class TestPDPTracker(unittest.TestCase):
    def test_72h_sla_bands_and_overdue_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = PDPTrackerStore(Path(tmp) / "tracker.db")
            t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
            inc = store.add_incident(
                title="Kebocoran log prompt pelanggan",
                severity="CRITICAL",
                affected_subjects=1200,
                discovered_at=t0.isoformat(),
            )
            self.assertEqual(inc["id"], "INC-0001")

            at_50h = store.get_incident("INC-0001", now=t0 + timedelta(hours=50))
            self.assertEqual(at_50h["sla_band"], "WARNING_LT_24H")
            self.assertEqual(at_50h["hours_remaining"], 22.0)

            at_68h = store.get_incident("INC-0001", now=t0 + timedelta(hours=68))
            self.assertEqual(at_68h["sla_band"], "CRITICAL_LT_6H")

            at_75h = store.get_incident("INC-0001", now=t0 + timedelta(hours=75))
            self.assertEqual(at_75h["sla_band"], "OVERDUE")
            self.assertTrue(at_75h["is_overdue"])

    def test_audit_hash_chain_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "audit.db"
            store = PDPTrackerStore(db_path)
            dsr = store.add_dsr(subject_ref="user-991", request_type="ERASURE")
            store.update_status("DSR", dsr["id"], "FULFILLED", note="Dihapus dari DB & vektor")

            valid = store.verify_audit_chain()
            self.assertTrue(valid["valid"])
            self.assertEqual(valid["events_checked"], 2)

            # Simulate unauthorized tampering in audit_events table.
            conn = sqlite3.connect(db_path)
            try:
                with conn:
                    conn.execute("UPDATE audit_events SET actor = 'attacker' WHERE seq = 1")
            finally:
                conn.close()

            tampered = store.verify_audit_chain()
            self.assertFalse(tampered["valid"])
            self.assertEqual(tampered["broken_seq"], 1)

    def test_cli_and_rest_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cli.db"
            md_path = Path(tmp) / "report.md"
            self.assertEqual(
                main(["--db", str(db_path), "add-incident", "--title", "Akses ilegal bucket", "--affected", "42"]),
                0,
            )
            self.assertEqual(main(["--db", str(db_path), "add-dsr", "--subject", "nik-hash-01"]), 0)
            self.assertEqual(main(["--db", str(db_path), "verify-audit"]), 0)
            self.assertEqual(
                main(["--db", str(db_path), "export-report", "--format", "md", "--out", str(md_path)]),
                0,
            )
            self.assertIn("INC-0001", md_path.read_text(encoding="utf-8"))

            server = create_server(host="127.0.0.1", port=0, store=PDPTrackerStore(db_path))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/summary", timeout=5) as resp:
                    summary = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(summary["total_incidents"], 1)
                    self.assertEqual(summary["total_dsr"], 1)
                    self.assertTrue(summary["audit_chain_valid"])
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()

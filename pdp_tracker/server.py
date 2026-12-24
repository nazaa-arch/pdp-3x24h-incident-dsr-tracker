"""Server entrypoint module exposing both the FastAPI app and legacy ThreadingHTTPServer."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .api import create_app
from .store import PDPTrackerStore

__all__ = ["create_app", "create_server"]


def create_server(
    host: str = "127.0.0.1",
    port: int = 8082,
    store: PDPTrackerStore | None = None,
) -> ThreadingHTTPServer:
    """Create a stdlib ThreadingHTTPServer (retained for lightweight/legacy callers)."""
    tracker = store or PDPTrackerStore()

    class TrackerHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_OPTIONS(self) -> None:
            self._send_json(204, {})

        def do_GET(self) -> None:
            if self.path == "/api/summary":
                self._send_json(200, tracker.summary())
                return
            if self.path in {"/api/audit/verify", "/v1/audit/verify"}:
                self._send_json(200, tracker.verify_chain())
                return
            if self.path in {"/api/incidents", "/v1/incidents"}:
                self._send_json(200, {"incidents": tracker.list_incidents()})
                return
            if self.path in {"/api/dsr", "/v1/dsr"}:
                self._send_json(200, {"dsr_requests": tracker.list_dsr()})
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            try:
                body = self._read_json()
            except json.JSONDecodeError as exc:
                self._send_json(400, {"error": f"Invalid JSON: {exc}"})
                return

            if self.path in {"/api/incidents", "/v1/incidents"}:
                title = str(body.get("title", "")).strip()
                if not title:
                    self._send_json(400, {"error": "title is required"})
                    return
                created = tracker.add_incident(
                    title=title,
                    severity=str(body.get("severity", "HIGH")),
                    affected_subjects=int(body.get("affected_subjects", 0)),
                    data_categories=body.get("data_categories"),
                    dpo_owner=str(body.get("dpo_owner", "DPO")),
                )
                self._send_json(201, created)
                return

            if self.path in {"/api/dsr", "/v1/dsr"}:
                subject_ref = str(body.get("subject_ref", "")).strip()
                if not subject_ref:
                    self._send_json(400, {"error": "subject_ref is required"})
                    return
                created = tracker.add_dsr(
                    subject_ref=subject_ref,
                    request_type=str(body.get("request_type", "deletion")),
                    channel=str(body.get("channel", "portal")),
                    assignee=str(body.get("assignee", "PrivacyOps")),
                )
                self._send_json(201, created)
                return

            self._send_json(404, {"error": "Not found"})

    return ThreadingHTTPServer((host, port), TrackerHandler)

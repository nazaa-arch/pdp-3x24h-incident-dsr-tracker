# Changelog

All notable changes to **pdp-3x24h-incident-dsr-tracker** are documented in this file.

## [1.0.0] - 2026-12-27 (`update`)

### Stable Release
- Promoted to stable `v1.0.0` release.

## [0.2.0] - 2026-12-24 (`update`)

### Added
- **Official `uupdp-mcp-skill>=1.1.0` integration** (`pdp_tracker/compliance.py`) as an optional `[uupdp]` dependency (and in `[dev]`/CI) with graceful embedded fallback and explicit non-legal-advice disclaimer, linking incidents and DSRs to `uupdp-046-breach-notification`, `uupdp-006-data-subject-rights`, `uupdp-043-retention-deletion`, and `uupdp-004-data-classification`.
- **Strict 3×24h (72-hour) SLA Engine (WIB & UTC)**: Tracks `Asia/Jakarta` (`+07:00`) and UTC timestamps with live remaining SLA hours and `SLA_ON_TRACK`, `SLA_WARNING` (`<12h`), `SLA_BREACHED` (`>72h`), and `SLA_CLOSED` states.
- **Data Pribadi Spesifik vs Umum Triage (Pasal 4 UU PDP)**: Automatically classifies biometric/CCTV face recognition, health, genetics, criminal record, children, financial, and sensitive recruitment data vs general personal data.
- **Indonesian Pasal 46 ayat (2) & (3) Written Breach Notification Draft Generator**: Auto-generates structured JSON + Markdown breach notifications covering all 3 mandatory statutory elements plus Pasal 46 ayat (3) public notification assessment (`generate-notice` CLI & `GET /v1/incidents/{id}/notification-draft`).
- **Full Pasal 5–13 DSR Lifecycle**: Supports `access`, `rectification`, `deletion` (with legacy `ERASURE` alias), `restriction`, `objection_automated`, `portability`, and `consent_withdrawal` with statutory article mappings and SLA countdowns.
- **Hardened Tamper-Evident SHA-256 Audit Chain (`verify_chain()`)**: Detects payload mutation, `prev_hash` breaks, and deleted rows (sequence gaps) in SQLite.
- **FastAPI REST API (`pdp_tracker/api.py`)**: Exposes `/health`, `/v1/incidents`, `/v1/incidents/{id}/notification-draft`, `/v1/dsr`, `/v1/audit/verify`, `/v1/audit/events`, and `/v1/compliance/catalog`, while preserving `/api/*` compatibility for `web/`.
- **`pyproject.toml` packaging, `ruff` linting, and expanded `pytest` suite** covering SLA math, biometric/CCTV triage, Pasal 46 drafts, DSR lifecycle, hash-chain tamper detection, live `uupdp-mcp-skill` integration + graceful fallback, FastAPI, and CLI.

## [0.1.1] - 2026-12-19 (`update`)

### Added
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running `unittest` on Python 3.11 and 3.13.
- CI status, update (`2026-12-19`), and MIT license badges in `README.md`.
- Repository `update` label and topic metadata for automated maintenance tracking.

### Verified
- All unit tests pass cleanly with `python -m unittest discover -s tests -v`.

## [0.1.0] - Selasa, 1 Desember 2026 (19.20 WIB)

### Added
- Initial MVP implementation for **PDP 3×24h Incident & DSR Tracker**.

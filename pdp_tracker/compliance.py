"""Integration with the official uupdp-mcp-skill>=1.1.0 catalog with graceful fallback.

This module links every incident and Data Subject Request (DSR) to the legal-reviewed
UU PDP (UU No. 27/2022) & PP 33/2026 control catalog. When ``uupdp-mcp-skill`` is not
installed, it falls back cleanly to a minimal embedded reference snapshot so core
tracking remains operational.
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any

LEGAL_DISCLAIMER = (
    "Alat bantu kepatuhan teknis untuk tim rekayasa dan privasi — bukan nasihat hukum "
    "(technical compliance tool, not legal advice). Verifikasi akhir tetap menjadi "
    "tanggung jawab Data Protection Officer (DPO) dan penasihat hukum organisasi."
)

CORE_CONTROL_IDS: tuple[str, ...] = (
    "uupdp-046-breach-notification",
    "uupdp-006-data-subject-rights",
    "uupdp-043-retention-deletion",
    "uupdp-004-data-classification",
)

_FALLBACK_CONTROLS: dict[str, dict[str, Any]] = {
    "uupdp-046-breach-notification": {
        "id": "uupdp-046-breach-notification",
        "title": "Pemberitahuan Kegagalan Pelindungan Data Pribadi (3x24 Jam)",
        "law": "UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        "article": "Pasal 46 ayat (1), ayat (2), dan ayat (3)",
        "obligation": (
            "Menyampaikan pemberitahuan tertulis paling lambat 3x24 jam (72 jam) kepada "
            "Subjek Data Pribadi dan Lembaga PDP dengan memuat 3 unsur wajib Pasal 46 ayat (2), "
            "serta pemberitahuan kepada masyarakat dalam hal tertentu sesuai Pasal 46 ayat (3)."
        ),
        "pp33_2026_effective_date": "2027-01-16",
        "source_url": "https://jdih.komdigi.go.id/produk_hukum/view/id/832/t/undangundang%2Bnomor%2B27%2Btahun%2B2022",
    },
    "uupdp-006-data-subject-rights": {
        "id": "uupdp-006-data-subject-rights",
        "title": "Pemenuhan Hak Subjek Data Pribadi (DSR)",
        "law": "UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        "article": "Pasal 5 s.d. Pasal 13",
        "obligation": (
            "Menyediakan mekanisme operasional dan teknis untuk permintaan informasi, akses/salinan, "
            "perbaikan, penghapusan/pemusnahan, penarikan persetujuan, keberatan pemrosesan otomatis, "
            "pembatasan pemrosesan, dan portabilitas data."
        ),
        "pp33_2026_effective_date": "2027-01-16",
        "source_url": "https://jdih.komdigi.go.id/produk_hukum/view/id/832/t/undangundang%2Bnomor%2B27%2Btahun%2B2022",
    },
    "uupdp-043-retention-deletion": {
        "id": "uupdp-043-retention-deletion",
        "title": "Masa Retensi, Pengakhiran Pemrosesan, dan Penghapusan Data",
        "law": "UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        "article": "Pasal 42 s.d. Pasal 44",
        "obligation": (
            "Menetapkan jadwal retensi eksplisit serta menerapkan mekanisme pengakhiran pemrosesan, "
            "penghapusan, dan pemusnahan Data Pribadi sesuai Pasal 42, Pasal 43, dan Pasal 44."
        ),
        "pp33_2026_effective_date": "2027-01-16",
        "source_url": "https://jdih.komdigi.go.id/produk_hukum/view/id/832/t/undangundang%2Bnomor%2B27%2Btahun%2B2022",
    },
    "uupdp-004-data-classification": {
        "id": "uupdp-004-data-classification",
        "title": "Klasifikasi Data Pribadi Spesifik dan Umum",
        "law": "UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi",
        "article": "Pasal 4 ayat (1), ayat (2), dan ayat (3)",
        "obligation": (
            "Mengidentifikasi dan mengklasifikasikan Data Pribadi Spesifik (kesehatan, biometrik, "
            "genetika, catatan kejahatan, data anak, keuangan pribadi, dll.) vs Data Pribadi Umum."
        ),
        "pp33_2026_effective_date": "2027-01-16",
        "source_url": "https://jdih.komdigi.go.id/produk_hukum/view/id/832/t/undangundang%2Bnomor%2B27%2Btahun%2B2022",
    },
}


def _serialize_uupdp_control(ctrl: Any) -> dict[str, Any]:
    """Convert a uupdp_mcp Control dataclass into a clean JSON-serializable dict."""
    citation = getattr(ctrl, "citation", None)
    pp33 = getattr(ctrl, "pp33_2026", None)
    return {
        "id": ctrl.id,
        "title": ctrl.title,
        "law": getattr(citation, "law", "UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi"),
        "article": getattr(citation, "article", ""),
        "excerpt": getattr(citation, "excerpt", ""),
        "obligation": getattr(ctrl, "obligation", ""),
        "accepted_evidence": list(getattr(ctrl, "accepted_evidence", ())),
        "roles": list(getattr(ctrl, "roles", ())),
        "tags": list(getattr(ctrl, "tags", ())),
        "source_url": getattr(citation, "source_url", ""),
        "verified_at": getattr(citation, "verified_at", None),
        "pp33_2026": asdict(pp33) if pp33 is not None and is_dataclass(pp33) else None,
    }


def load_compliance_catalog(*, force_fallback: bool = False) -> dict[str, Any]:
    """Load the official uupdp-mcp-skill>=1.1.0 catalog or return graceful fallback metadata."""
    if not force_fallback:
        try:
            import uupdp_mcp  # type: ignore[import-not-found]

            catalog = uupdp_mcp.load_catalog()
            version = uupdp_mcp.get_catalog_version()
            manifest = getattr(catalog, "manifest", None)

            controls: dict[str, dict[str, Any]] = {}
            for cid in CORE_CONTROL_IDS:
                ctrl = catalog.get_control(cid)
                if ctrl is not None:
                    controls[cid] = _serialize_uupdp_control(ctrl)
                elif cid in _FALLBACK_CONTROLS:
                    controls[cid] = dict(_FALLBACK_CONTROLS[cid])

            return {
                "source": "uupdp-mcp-skill",
                "uupdp_mcp_installed": True,
                "catalog_version": str(version),
                "law_reference": getattr(
                    manifest,
                    "law_reference",
                    "UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi & PP No. 33 Tahun 2026",
                ),
                "review_status": getattr(manifest, "review_status", "peer_reviewed_legal_background"),
                "reviewer": getattr(manifest, "reviewer", None),
                "reviewed_at": getattr(manifest, "reviewed_at", None),
                "disclaimer": getattr(manifest, "disclaimer", LEGAL_DISCLAIMER),
                "tool_disclaimer": LEGAL_DISCLAIMER,
                "total_catalog_controls": len(getattr(catalog, "controls", ())),
                "core_controls": controls,
            }
        except Exception:  # noqa: BLE001
            pass

    return {
        "source": "fallback",
        "uupdp_mcp_installed": False,
        "catalog_version": "1.1.0-fallback",
        "law_reference": "UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi & PP No. 33 Tahun 2026",
        "review_status": "embedded_fallback_snapshot",
        "reviewer": None,
        "reviewed_at": None,
        "disclaimer": LEGAL_DISCLAIMER,
        "tool_disclaimer": LEGAL_DISCLAIMER,
        "total_catalog_controls": len(_FALLBACK_CONTROLS),
        "core_controls": {cid: dict(val) for cid, val in _FALLBACK_CONTROLS.items()},
    }


def resolve_controls(control_ids: list[str], *, force_fallback: bool = False) -> list[dict[str, Any]]:
    """Resolve a list of uupdp-mcp-skill control IDs into concise reference summaries."""
    cat = load_compliance_catalog(force_fallback=force_fallback)
    core = cat["core_controls"]
    resolved: list[dict[str, Any]] = []
    for cid in control_ids:
        entry = core.get(cid) or _FALLBACK_CONTROLS.get(cid)
        if entry:
            resolved.append(
                {
                    "id": entry["id"],
                    "title": entry["title"],
                    "article": entry["article"],
                    "source": cat["source"],
                    "catalog_version": cat["catalog_version"],
                }
            )
    return resolved

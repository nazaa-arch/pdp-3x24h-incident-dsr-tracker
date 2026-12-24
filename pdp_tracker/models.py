"""SLA deadline calculations (3x24h / 72h), Data Pribadi classification, DSR definitions,
Indonesian Pasal 46 breach notification draft generation, and SHA-256 audit hash helpers
for UU PDP (UU No. 27/2022) & PP No. 33 Tahun 2026.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .compliance import LEGAL_DISCLAIMER

SLA_HOURS = 72
SLA_WARNING_HOURS = 12

CLOSED_INCIDENT_STATUSES = {"NOTIFIED_ALL", "CLOSED"}
CLOSED_DSR_STATUSES = {"FULFILLED", "REJECTED_WITH_BASIS", "CLOSED"}

VALID_INCIDENT_STATUSES = {
    "TRIAGE",
    "CONTAINED",
    "NOTIFIED_SUBJECTS",
    "NOTIFIED_REGULATOR",
    "NOTIFIED_ALL",
    "CLOSED",
}

VALID_DSR_STATUSES = {
    "OPEN",
    "IDENTITY_VERIFIED",
    "IN_PROGRESS",
    "FULFILLED",
    "REJECTED_WITH_BASIS",
    "CLOSED",
}

# Canonical Pasal 5-13 DSR request types with statutory references and linked controls.
DSR_TYPE_SPECS: dict[str, dict[str, Any]] = {
    "access": {
        "label_id": "Hak Informasi & Akses/Salinan Data Pribadi",
        "pasal_reference": "Pasal 5 & Pasal 7 UU PDP",
        "controls": ["uupdp-006-data-subject-rights"],
    },
    "rectification": {
        "label_id": "Hak Melengkapi, Memperbarui, & Memperbaiki Data Pribadi",
        "pasal_reference": "Pasal 6 UU PDP",
        "controls": ["uupdp-006-data-subject-rights"],
    },
    "deletion": {
        "label_id": "Hak Mengakhiri Pemrosesan, Menghapus, & Memusnahkan Data Pribadi",
        "pasal_reference": "Pasal 8 jo. Pasal 42–44 UU PDP",
        "controls": ["uupdp-006-data-subject-rights", "uupdp-043-retention-deletion"],
    },
    "restriction": {
        "label_id": "Hak Menunda atau Membatasi Pemrosesan Data Pribadi",
        "pasal_reference": "Pasal 11 UU PDP",
        "controls": ["uupdp-006-data-subject-rights"],
    },
    "objection_automated": {
        "label_id": "Hak Keberatan atas Pemrosesan Otomatis / Pemrofilan",
        "pasal_reference": "Pasal 10 UU PDP",
        "controls": ["uupdp-006-data-subject-rights"],
    },
    "portability": {
        "label_id": "Hak Portabilitas Data Pribadi",
        "pasal_reference": "Pasal 13 UU PDP",
        "controls": ["uupdp-006-data-subject-rights"],
    },
    "consent_withdrawal": {
        "label_id": "Hak Menarik Kembali Persetujuan Pemrosesan Data Pribadi",
        "pasal_reference": "Pasal 9 jo. Pasal 43 UU PDP",
        "controls": ["uupdp-006-data-subject-rights", "uupdp-043-retention-deletion"],
    },
}

DSR_TYPE_ALIASES: dict[str, str] = {
    "erasure": "deletion",
    "delete": "deletion",
    "penghapusan": "deletion",
    "akses": "access",
    "koreksi": "rectification",
    "perbaikan": "rectification",
    "pembatasan": "restriction",
    "keberatan": "objection_automated",
    "portabilitas": "portability",
    "tarik_persetujuan": "consent_withdrawal",
    "withdraw_consent": "consent_withdrawal",
}

# Keyword rules for UU PDP Pasal 4 ayat (2) Data Pribadi Spesifik detection.
SPECIFIC_DATA_KEYWORDS: dict[str, tuple[str, ...]] = {
    "biometric_cctv": (
        "biometrik",
        "biometric",
        "cctv",
        "wajah",
        "face",
        "facial",
        "sidik jari",
        "fingerprint",
        "iris",
        "retina",
        "voiceprint",
        "suara biometrik",
        "face_embedding",
    ),
    "health": (
        "kesehatan",
        "health",
        "medis",
        "medical",
        "diagnosa",
        "rekam medis",
        "mcu",
        "psikotes",
        "psikometri",
    ),
    "genetics": ("genetik", "genetika", "genetic", "dna"),
    "criminal_record": ("catatan kejahatan", "skck", "criminal", "background check", "pidana"),
    "children": ("anak", "child", "children", "minor", "siswa", "pelajar"),
    "financial": (
        "keuangan",
        "financial",
        "rekening",
        "bank",
        "kartu kredit",
        "credit card",
        "gaji",
        "payroll",
        "slip gaji",
        "npwp",
        "kredit",
        "pinjaman",
    ),
    "recruitment_sensitive": (
        "rekrutmen",
        "recruitment",
        "pelamar",
        "candidate",
        "cv_biometric",
        "video_interview",
    ),
}


def get_jakarta_tz() -> timezone | ZoneInfo:
    """Return Asia/Jakarta timezone (WIB, UTC+7) with deterministic fallback."""
    try:
        return ZoneInfo("Asia/Jakarta")
    except ZoneInfoNotFoundError:
        return timezone(timedelta(hours=7), name="WIB")


WIB_TZ = get_jakarta_tz()


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def parse_iso_utc(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp into timezone-aware UTC datetime."""
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def to_wib_iso(dt_or_iso: datetime | str) -> str:
    """Format a datetime or ISO-8601 string in Asia/Jakarta (WIB, +07:00)."""
    dt = parse_iso_utc(dt_or_iso) if isinstance(dt_or_iso, str) else dt_or_iso.astimezone(UTC)
    return dt.astimezone(WIB_TZ).isoformat()


def compute_deadline_iso(created_at_iso: str, hours: int = SLA_HOURS) -> str:
    """Return ISO-8601 UTC deadline 72 hours (3x24h) after discovery/receipt."""
    return (parse_iso_utc(created_at_iso) + timedelta(hours=hours)).isoformat()


def normalize_dsr_type(raw_type: str) -> str:
    """Normalize a DSR type (Pasal 5-13) and validate against supported canonical values."""
    key = raw_type.strip().lower().replace("-", "_").replace(" ", "_")
    canonical = DSR_TYPE_ALIASES.get(key, key)
    if canonical not in DSR_TYPE_SPECS:
        allowed = ", ".join(sorted(DSR_TYPE_SPECS.keys()))
        raise ValueError(f"Unsupported DSR request_type '{raw_type}'. Allowed values: {allowed}")
    return canonical


def classify_data_categories(
    categories: list[str],
    *,
    title: str = "",
    affected_subjects: int = 0,
    severity: str = "HIGH",
) -> dict[str, Any]:
    """Classify exposed/processed personal data as Data Pribadi Spesifik vs Umum (Pasal 4 UU PDP)."""
    corpus = " ".join([title, *categories]).lower()
    matched_specific: list[str] = []
    for bucket, keywords in SPECIFIC_DATA_KEYWORDS.items():
        if any(kw in corpus for kw in keywords):
            matched_specific.append(bucket)

    is_specific = len(matched_specific) > 0
    classification = "SPESIFIK" if is_specific else "UMUM"
    requires_public_notice = bool(
        is_specific or affected_subjects >= 1000 or severity.upper() == "CRITICAL"
    )
    recommended_severity = "CRITICAL" if ("biometric_cctv" in matched_specific or "health" in matched_specific or "children" in matched_specific) else severity.upper()

    return {
        "data_classification": classification,
        "is_specific_data": is_specific,
        "specific_categories_detected": matched_specific,
        "requires_public_notice_assessment": requires_public_notice,
        "recommended_severity": recommended_severity,
    }


def compute_sla_status(
    deadline_iso: str,
    status: str,
    closed_statuses: set[str],
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate remaining SLA hours, strict SLA state (SLA_WARNING <12h, SLA_BREACHED >72h),
    and urgency band for an incident or DSR.
    """
    if status in closed_statuses:
        return {
            "sla_state": "SLA_CLOSED",
            "sla_band": "CLOSED",
            "hours_remaining": 0.0,
            "is_overdue": False,
        }

    ref = now or utc_now()
    deadline = parse_iso_utc(deadline_iso)
    hours_remaining = round((deadline - ref).total_seconds() / 3600.0, 2)

    if hours_remaining < 0:
        sla_state = "SLA_BREACHED"
        band = "OVERDUE"
    elif hours_remaining < SLA_WARNING_HOURS:
        sla_state = "SLA_WARNING"
        band = "CRITICAL_LT_6H" if hours_remaining <= 6 else "WARNING_LT_24H"
    else:
        sla_state = "SLA_ON_TRACK"
        band = "WARNING_LT_24H" if hours_remaining <= 24 else "ON_TRACK"

    return {
        "sla_state": sla_state,
        "sla_band": band,
        "hours_remaining": hours_remaining,
        "is_overdue": hours_remaining < 0,
    }


def generate_breach_notification_draft(
    incident: dict[str, Any],
    *,
    organization_name: str = "[Nama Pengendali Data Pribadi]",
    dpo_contact: str = "[Email / Telepon Resmi DPO]",
) -> dict[str, Any]:
    """Generate an Indonesian Pasal 46 ayat (2) & (3) written breach notification draft.

    Covers all three mandatory statutory elements of Pasal 46 ayat (2) UU PDP:
    1. Data Pribadi yang terungkap
    2. Kapan dan bagaimana Data Pribadi terungkap
    3. Upaya penanganan dan pemulihan atas terungkapnya Data Pribadi
    Plus Pasal 46 ayat (3) public notification assessment when applicable.
    """
    categories = incident.get("data_categories", [])
    categories_str = ", ".join(categories) if categories else "Data Pribadi terdampak (sedang diverifikasi)"
    classification = incident.get("data_classification", "UMUM")
    specific_list = incident.get("specific_categories_detected", [])
    specific_note = (
        f"Termasuk Data Pribadi Spesifik ({', '.join(specific_list)}) sesuai Pasal 4 ayat (2) UU PDP."
        if specific_list
        else "Terkategori Data Pribadi Umum sesuai Pasal 4 ayat (3) UU PDP."
    )

    discovered_wib = incident.get("discovered_at_wib") or to_wib_iso(incident["discovered_at"])
    discovered_utc = incident.get("discovered_at_utc") or incident["discovered_at"]
    deadline_wib = incident.get("deadline_at_wib") or to_wib_iso(incident["deadline_at"])
    deadline_utc = incident.get("deadline_at_utc") or incident["deadline_at"]

    vector = incident.get("incident_vector") or (
        "Sedang dalam investigasi forensik internal; kronologi teknis lengkap akan diperbarui "
        "pada pemberitahuan lanjutan."
    )
    mitigation = incident.get("mitigation_actions") or (
        "Isolasi sistem terdampak, pencabutan kredensial/akses tidak sah, audit log akses, "
        "dan pendampingan perlindungan bagi Subjek Data Pribadi terdampak."
    )
    public_notice_required = bool(incident.get("requires_public_notice_assessment", False))

    elements = {
        "unsur_1_data_terungkap": {
            "klasifikasi": classification,
            "kategori_data": categories,
            "kategori_spesifik_terdeteksi": specific_list,
            "estimasi_subjek_terdampak": incident.get("affected_subjects", 0),
            "ringkasan": f"Kategori data: {categories_str}. {specific_note}",
        },
        "unsur_2_kapan_dan_bagaimana": {
            "waktu_penemuan_wib": discovered_wib,
            "waktu_penemuan_utc": discovered_utc,
            "tenggat_notifikasi_3x24_jam_wib": deadline_wib,
            "tenggat_notifikasi_3x24_jam_utc": deadline_utc,
            "kronologi_dan_vektor": vector,
        },
        "unsur_3_penanganan_dan_pemulihan": {
            "upaya_pengendali": mitigation,
            "rekomendasi_subjek_data": (
                "Waspadai upaya phishing/penipuan yang mengatasnamakan organisasi, "
                "segera ganti kata sandi terkait, dan hubungi DPO untuk bantuan verifikasi."
            ),
            "kontak_dpo": f"{incident.get('dpo_owner', 'DPO')} — {dpo_contact}",
        },
    }

    public_notice_section = (
        "\n## 4. Penilaian Pemberitahuan kepada Masyarakat (Pasal 46 ayat (3) UU PDP)\n"
        "- **Status**: **DIREKOMENDASIKAN UNTUK DIEVALUASI SEGERA** "
        "(insiden melibatkan Data Pribadi Spesifik, tingkat keparahan CRITICAL, atau skala subjek terdampak luas).\n"
        "- Siapkan pengumuman publik melalui situs resmi dan kanal komunikasi publik apabila kegagalan "
        "pelindungan mengganggu layanan publik dan/atau berdampak serius bagi kepentingan masyarakat.\n"
        if public_notice_required
        else "\n## 4. Penilaian Pemberitahuan kepada Masyarakat (Pasal 46 ayat (3) UU PDP)\n"
        "- **Status**: Evaluasi standar oleh DPO sesuai cakupan dampak terhadap layanan publik/masyarakat.\n"
    )

    markdown = (
        f"# Draf Pemberitahuan Tertulis Kegagalan Pelindungan Data Pribadi ({incident['id']})\n\n"
        f"> **Dasar Hukum**: Pasal 46 ayat (1), ayat (2), dan ayat (3) UU No. 27 Tahun 2022 tentang "
        f"Pelindungan Data Pribadi (UU PDP) jo. PP No. 33 Tahun 2026.\n"
        f"> **Disclaimer**: {LEGAL_DISCLAIMER}\n\n"
        f"- **Pengendali Data Pribadi**: {organization_name}\n"
        f"- **Nomor Referensi Insiden**: `{incident['id']}` — {incident['title']}\n"
        f"- **Status SLA 3×24 Jam**: `{incident.get('sla_state', 'SLA_ON_TRACK')}` "
        f"(sisa `{incident.get('hours_remaining', 0.0)}` jam)\n"
        f"- **Tujuan Pemberitahuan**: Subjek Data Pribadi terdampak & Lembaga Pelindungan Data Pribadi\n\n"
        f"## 1. Data Pribadi yang Terungkap (Pasal 46 ayat (2) huruf a)\n"
        f"- **Klasifikasi**: Data Pribadi **{classification}**\n"
        f"- **Kategori Data Terdampak**: {categories_str}\n"
        f"- **Catatan Klasifikasi**: {specific_note}\n"
        f"- **Perkiraan Jumlah Subjek Data Terdampak**: {incident.get('affected_subjects', 0)} subjek\n\n"
        f"## 2. Kapan dan Bagaimana Data Pribadi Terungkap (Pasal 46 ayat (2) huruf b)\n"
        f"- **Waktu Penemuan (WIB / Asia/Jakarta)**: `{discovered_wib}`\n"
        f"- **Waktu Penemuan (UTC)**: `{discovered_utc}`\n"
        f"- **Batas Akhir Pemberitahuan 3×24 Jam (WIB)**: `{deadline_wib}`\n"
        f"- **Batas Akhir Pemberitahuan 3×24 Jam (UTC)**: `{deadline_utc}`\n"
        f"- **Kronologi / Vektor Kejadian**: {vector}\n\n"
        f"## 3. Upaya Penanganan dan Pemulihan (Pasal 46 ayat (2) huruf c)\n"
        f"- **Langkah Penanganan & Pemulihan Pengendali**: {mitigation}\n"
        f"- **Langkah Perlindungan bagi Subjek Data**: {elements['unsur_3_penanganan_dan_pemulihan']['rekomendasi_subjek_data']}\n"
        f"- **Kontak Pejabat Pelindungan Data (DPO)**: {incident.get('dpo_owner', 'DPO')} ({dpo_contact})\n"
        f"{public_notice_section}"
    )

    return {
        "incident_id": incident["id"],
        "law_reference": "Pasal 46 ayat (1)–(3) UU No. 27 Tahun 2022 (UU PDP) & PP No. 33 Tahun 2026",
        "linked_controls": incident.get(
            "linked_controls",
            ["uupdp-046-breach-notification", "uupdp-004-data-classification"],
        ),
        "requires_public_notice_assessment": public_notice_required,
        "mandatory_elements": elements,
        "disclaimer": LEGAL_DISCLAIMER,
        "markdown": markdown,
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

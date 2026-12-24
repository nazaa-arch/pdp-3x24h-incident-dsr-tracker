"""Tests for 3x24h (72h) SLA engine (WIB & UTC), Data Pribadi Spesifik vs Umum triage,
and Indonesian Pasal 46 ayat (2) & (3) written breach notification draft generation.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from pdp_tracker.compliance import LEGAL_DISCLAIMER
from pdp_tracker.models import classify_data_categories
from pdp_tracker.store import PDPTrackerStore


def test_72h_sla_states_and_wib_utc_timestamps(tmp_path: Path) -> None:
    store = PDPTrackerStore(tmp_path / "sla.db")
    # Input timestamp in Asia/Jakarta (+07:00 WIB)
    discovered_wib_in = "2026-12-20T14:00:00+07:00"
    t0_utc = datetime(2026, 12, 20, 7, 0, tzinfo=UTC)

    inc = store.add_incident(
        title="Eksposur arsip pelamar kerja pada object storage",
        severity="HIGH",
        affected_subjects=250,
        data_categories=["nama", "email", "rekrutmen"],
        discovered_at=discovered_wib_in,
    )

    assert inc["discovered_at_utc"] == "2026-12-20T07:00:00+00:00"
    assert inc["discovered_at_wib"] == "2026-12-20T14:00:00+07:00"
    assert inc["deadline_at_utc"] == "2026-12-23T07:00:00+00:00"
    assert inc["deadline_at_wib"] == "2026-12-23T14:00:00+07:00"

    # At +50h -> 22h remaining -> SLA_ON_TRACK (>= 12h), sla_band WARNING_LT_24H
    at_50h = store.get_incident(inc["id"], now=t0_utc + timedelta(hours=50))
    assert at_50h is not None
    assert at_50h["hours_remaining"] == 22.0
    assert at_50h["sla_state"] == "SLA_ON_TRACK"
    assert at_50h["sla_band"] == "WARNING_LT_24H"
    assert at_50h["is_overdue"] is False

    # At +62h -> 10h remaining -> SLA_WARNING (< 12h)
    at_62h = store.get_incident(inc["id"], now=t0_utc + timedelta(hours=62))
    assert at_62h is not None
    assert at_62h["hours_remaining"] == 10.0
    assert at_62h["sla_state"] == "SLA_WARNING"
    assert at_62h["is_overdue"] is False

    # At +73h -> -1h remaining -> SLA_BREACHED (> 72h)
    at_73h = store.get_incident(inc["id"], now=t0_utc + timedelta(hours=73))
    assert at_73h is not None
    assert at_73h["hours_remaining"] == -1.0
    assert at_73h["sla_state"] == "SLA_BREACHED"
    assert at_73h["sla_band"] == "OVERDUE"
    assert at_73h["is_overdue"] is True

    # Once closed, SLA state transitions to SLA_CLOSED
    store.update_status("INCIDENT", inc["id"], "NOTIFIED_ALL", note="Notifikasi terkirim ke subjek & lembaga")
    closed = store.get_incident(inc["id"], now=t0_utc + timedelta(hours=80))
    assert closed is not None
    assert closed["sla_state"] == "SLA_CLOSED"
    assert closed["is_overdue"] is False


def test_biometric_cctv_and_specific_vs_general_classification(tmp_path: Path) -> None:
    store = PDPTrackerStore(tmp_path / "triage.db")

    bio_inc = store.add_incident(
        title="Kebocoran embedding wajah CCTV absensi kantor cabang",
        severity="HIGH",
        affected_subjects=420,
        data_categories=["biometrik", "cctv_face_embedding", "rekrutmen"],
        incident_vector="Misconfigured S3 bucket policy pada server analitik CCTV.",
        mitigation_actions="Bucket dikunci, rotasi IAM key, dan audit log akses dilakukan.",
    )
    assert bio_inc["data_classification"] == "SPESIFIK"
    assert bio_inc["is_specific_data"] is True
    assert "biometric_cctv" in bio_inc["specific_categories_detected"]
    assert bio_inc["requires_public_notice_assessment"] is True
    assert bio_inc["recommended_severity"] == "CRITICAL"
    assert "uupdp-046-breach-notification" in bio_inc["linked_controls"]
    assert "uupdp-004-data-classification" in bio_inc["linked_controls"]

    general_triage = classify_data_categories(["nama_lengkap", "jenis_kelamin", "kewarganegaraan"])
    assert general_triage["data_classification"] == "UMUM"
    assert general_triage["is_specific_data"] is False
    assert general_triage["specific_categories_detected"] == []

    # Financial, health, and children categories are also Data Pribadi Spesifik
    multi = classify_data_categories(["rekam medis", "rekening bank", "data anak"])
    assert multi["data_classification"] == "SPESIFIK"
    assert set(multi["specific_categories_detected"]) >= {"health", "financial", "children"}


def test_pasal_46_notification_draft_contains_three_mandatory_elements(tmp_path: Path) -> None:
    store = PDPTrackerStore(tmp_path / "notice.db")
    inc = store.add_incident(
        title="Akses tidak sah pada database pelamar & biometrik wawancara",
        severity="CRITICAL",
        affected_subjects=1500,
        data_categories=["biometrik", "rekrutmen", "gaji"],
        incident_vector="Kompromi token API layanan HR internal.",
        mitigation_actions="Token dicabut, MFA dipaksakan, dan forensik log dijalankan.",
    )

    draft = store.generate_notification_draft(
        inc["id"],
        organization_name="PT Contoh Teknologi Nusantara (Sintetis)",
        dpo_contact="dpo@contoh-sintetis.id",
    )

    assert draft["incident_id"] == inc["id"]
    assert draft["requires_public_notice_assessment"] is True
    assert draft["disclaimer"] == LEGAL_DISCLAIMER
    elements = draft["mandatory_elements"]
    assert "unsur_1_data_terungkap" in elements
    assert "unsur_2_kapan_dan_bagaimana" in elements
    assert "unsur_3_penanganan_dan_pemulihan" in elements
    assert elements["unsur_1_data_terungkap"]["klasifikasi"] == "SPESIFIK"
    assert "Kompromi token API" in elements["unsur_2_kapan_dan_bagaimana"]["kronologi_dan_vektor"]
    assert "Token dicabut" in elements["unsur_3_penanganan_dan_pemulihan"]["upaya_pengendali"]

    md = draft["markdown"]
    assert "Pasal 46 ayat (2) huruf a" in md
    assert "Pasal 46 ayat (2) huruf b" in md
    assert "Pasal 46 ayat (2) huruf c" in md
    assert "Pasal 46 ayat (3)" in md
    assert "PT Contoh Teknologi Nusantara (Sintetis)" in md
    assert "bukan nasihat hukum" in md

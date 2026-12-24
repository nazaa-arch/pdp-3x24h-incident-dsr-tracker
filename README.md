# pdp-3x24h-incident-dsr-tracker

[![CI](https://github.com/nazaa-arch/pdp-3x24h-incident-dsr-tracker/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/pdp-3x24h-incident-dsr-tracker/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.2.0-0969da)
![UU PDP](https://img.shields.io/badge/UU%20PDP-27%2F2022%20%26%20PP%2033%2F2026-1f883d)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Pelacak kepatuhan **UU PDP (UU No. 27 Tahun 2022)** & **PP No. 33 Tahun 2026** tingkat produksi untuk:
- **Notifikasi Kegagalan Pelindungan Data Pribadi 3×24 Jam / 72 Jam** (Pasal 46 ayat (1)–(3)) beserta generator draf pemberitahuan tertulis berbahasa Indonesia.
- **Siklus Hidup Permintaan Hak Subjek Data / DSR** (Pasal 5–13) untuk seluruh 7 jenis hak utama.
- **Triage Data Pribadi Spesifik vs Umum** (Pasal 4 ayat (1)–(3)), termasuk insiden data biometrik/CCTV pengenalan wajah, rekrutmen, kesehatan, anak, dan keuangan pribadi.
- **Jejak Audit Berantai SHA-256 (*Tamper-Evident*)** di SQLite dengan verifikasi kriptografis (`verify_chain()`).
- **Integrasi Katalog Resmi [`uupdp-mcp-skill>=1.1.0`](https://pypi.org/project/uupdp-mcp-skill/)** dengan *graceful fallback* otomatis.

> **Disclaimer**: Repositori ini adalah **alat bantu kepatuhan teknis** untuk tim rekayasa, keamanan, dan privasi — **bukan nasihat hukum** (*technical compliance tool, not legal advice*). Seluruh contoh insiden dan subjek data bersifat **sintetis**. Keputusan hukum dan pelaporan resmi tetap menjadi tanggung jawab Data Protection Officer (DPO) dan penasihat hukum organisasi.

---

## Fitur Utama

### 1. Integrasi `uupdp-mcp-skill>=1.1.0` (PyPI) + Graceful Fallback
Setiap insiden dan tiket DSR otomatis ditautkan ke katalog kontrol UU PDP & PP 33/2026 yang telah ditinjau secara hukum pada `uupdp-mcp-skill` v1.1.0:
- `uupdp-046-breach-notification` — Pasal 46 ayat (1)–(3) (Notifikasi 3×24 jam & 3 unsur wajib)
- `uupdp-006-data-subject-rights` — Pasal 5–13 (Hak Subjek Data Pribadi / DSR)
- `uupdp-043-retention-deletion` — Pasal 42–44 (Retensi, pengakhiran pemrosesan, penghapusan, & pemusnahan)
- `uupdp-004-data-classification` — Pasal 4 ayat (1)–(3) (Klasifikasi Data Pribadi Spesifik vs Umum)

Jika `uupdp-mcp-skill` belum terpasang, sistem otomatis menggunakan *embedded fallback snapshot* tanpa mengganggu operasional.

### 2. Mesin SLA 3×24 Jam (72 Jam) WIB & UTC + Draf Notifikasi Pasal 46
- Mencatat waktu penemuan dan tenggat 72 jam dalam **`Asia/Jakarta` (WIB, `+07:00`)** sekaligus **UTC**.
- Menghitung sisa jam SLA secara langsung dengan status ketat:
  - `SLA_ON_TRACK` (`>= 12` jam tersisa)
  - `SLA_WARNING` (`< 12` jam tersisa)
  - `SLA_BREACHED` (`> 72` jam / melewati tenggat)
  - `SLA_CLOSED` (insiden/DSR telah ditutup)
- Mengklasifikasikan otomatis **Data Pribadi Spesifik** (biometrik/CCTV wajah, kesehatan, genetika, catatan kejahatan, anak, keuangan pribadi, data sensitif rekrutmen) vs **Data Pribadi Umum**.
- Menghasilkan draf pemberitahuan tertulis Pasal 46 ayat (2) & (3) berbahasa Indonesia yang memuat **3 unsur wajib**:
  1. Data Pribadi yang terungkap (`Pasal 46 ayat (2) huruf a`)
  2. Kapan dan bagaimana Data Pribadi terungkap (`Pasal 46 ayat (2) huruf b`)
  3. Upaya penanganan dan pemulihan (`Pasal 46 ayat (2) huruf c`)
  4. Penilaian pemberitahuan kepada masyarakat (`Pasal 46 ayat (3)`)

### 3. Siklus Hidup DSR Lengkap (Pasal 5–13)
Mendukung seluruh 7 tipe permintaan hak subjek data:
| `request_type` | Dasar Hukum | Deskripsi |
| --- | --- | --- |
| `access` | Pasal 5 & Pasal 7 | Hak informasi, akses, dan salinan Data Pribadi |
| `rectification` | Pasal 6 | Hak melengkapi, memperbarui, & memperbaiki kesalahan |
| `deletion` *(alias: `ERASURE`)* | Pasal 8 jo. Pasal 42–44 | Hak mengakhiri pemrosesan, menghapus, & memusnahkan |
| `restriction` | Pasal 11 | Hak menunda atau membatasi pemrosesan secara proporsional |
| `objection_automated` | Pasal 10 | Hak keberatan atas pemrosesan otomatis / pemrofilan |
| `portability` | Pasal 13 | Hak portabilitas Data Pribadi |
| `consent_withdrawal` | Pasal 9 jo. Pasal 43 | Hak menarik kembali persetujuan pemrosesan |

### 4. Jejak Audit Berantai SHA-256 (*Tamper-Evident*)
Setiap pembuatan insiden, DSR, dan perubahan status dicatat pada tabel `audit_events` yang terikat secara kriptografis ke *hash* event sebelumnya (`GENESIS_HASH = "0" * 64`). Fungsi `verify_chain()` mendeteksi mutasi kolom, kerusakan `prev_hash`, maupun penghapusan baris di tengah rantai.

---

## Instalasi

```bash
git clone https://github.com/nazaa-arch/pdp-3x24h-incident-dsr-tracker.git
cd pdp-3x24h-incident-dsr-tracker

# Instalasi inti + katalog resmi uupdp-mcp-skill (direkomendasikan)
pip install -e ".[uupdp]"

# Atau instalasi lengkap untuk pengembangan & pengujian
pip install -e ".[dev]"
```

---

## Contoh Penggunaan CLI (Data Sintetis)

```bash
# 1. Catat insiden kebocoran data biometrik/CCTV (otomatis diklasifikasikan SPESIFIK)
pdp-tracker add-incident \
  --title "Eksposur embedding wajah CCTV absensi kantor cabang" \
  --severity CRITICAL \
  --affected 420 \
  --categories "biometrik,cctv_wajah,rekrutmen" \
  --vector "Bucket penyimpanan analitik CCTV terbuka tanpa autentikasi." \
  --mitigation "Akses bucket ditutup, kunci API dirotasi, dan log akses diaudit."

# 2. Hasilkan draf pemberitahuan tertulis Pasal 46 ayat (2) & (3)
pdp-tracker generate-notice --id INC-0001 --org "PT Contoh Nusantara (Sintetis)" --out Notice-INC-0001.md

# 3. Catat permintaan hak subjek data (DSR Pasal 5-13)
pdp-tracker add-dsr --subject "pelamar-sintetis-042" --type objection_automated --categories "rekrutmen"
pdp-tracker add-dsr --subject "subjek-sintetis-8821" --type deletion --categories "biometrik"

# 4. Perbarui status & verifikasi rantai audit SHA-256
pdp-tracker update-status --entity-type DSR --id DSR-0001 --status FULFILLED --note "Review manual selesai"
pdp-tracker verify-audit

# 5. Lihat katalog kontrol uupdp-mcp-skill yang aktif & ekspor laporan kepatuhan
pdp-tracker catalog
pdp-tracker export-report --format md --out SLA-Report.md

# 6. Jalankan FastAPI REST API (port 8082) & dashboard Next.js (opsional)
pdp-tracker serve --host 127.0.0.1 --port 8082
```

---

## Endpoint FastAPI

| Method | Path | Deskripsi |
| --- | --- | --- |
| `GET` | `/health` | Status layanan, versi, integritas audit chain, & status katalog `uupdp-mcp-skill` |
| `GET` | `/v1/incidents` | Daftar insiden (filter opsional `?sla_state=` & `?classification=SPESIFIK\|UMUM`) |
| `POST` | `/v1/incidents` | Daftarkan insiden baru dengan triage otomatis & tenggat 72 jam WIB/UTC |
| `GET` | `/v1/incidents/{id}` | Detail insiden + tautan kontrol UU PDP |
| `PATCH` | `/v1/incidents/{id}/status` | Perbarui status insiden & catat ke audit ledger |
| `GET` | `/v1/incidents/{id}/notification-draft` | Draf pemberitahuan tertulis Pasal 46 ayat (2) & (3) |
| `GET` | `/v1/dsr` | Daftar DSR (filter opsional `?request_type=` & `?sla_state=`) |
| `POST` | `/v1/dsr` | Daftarkan DSR baru (Pasal 5–13) |
| `GET` | `/v1/dsr/{id}` | Detail DSR |
| `PATCH` | `/v1/dsr/{id}/status` | Perbarui status DSR |
| `GET` | `/v1/audit/verify` | Verifikasi integritas rantai SHA-256 (`verify_chain()`) |
| `GET` | `/v1/audit/events` | Daftar event pada audit ledger |
| `GET` | `/v1/compliance/catalog` | Katalog kontrol `uupdp-mcp-skill` (atau fallback) + disclaimer |

Endpoint kompatibilitas `/api/summary`, `/api/incidents`, `/api/dsr`, dan `/api/audit/verify` tetap tersedia untuk dasbor Next.js di `web/`.

---

## Pengujian & Linting

```bash
ruff check .
pytest -v
```

## Lisensi

MIT License — lihat [LICENSE](LICENSE).

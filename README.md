# pdp-3x24h-incident-dsr-tracker

[![CI](https://github.com/nazaa-arch/pdp-3x24h-incident-dsr-tracker/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/pdp-3x24h-incident-dsr-tracker/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Dasbor & CLI kepatuhan (**Python + TypeScript / Next.js**) untuk melacak tenggat **3×24 jam (72 jam)** notifikasi insiden kebocoran data dan permintaan hak subjek data (*Data Subject Request / DSR*) sesuai **UU PDP (UU No. 27/2022)** dan **PP No. 33 Tahun 2026**, dilengkapi **jejak audit berantai SHA-256 (*tamper-evident*)**.

## Tujuan

Menjelang berlakunya **PP No. 33 Tahun 2026** (dengan risiko denda hingga 2% pendapatan tahunan), pengendali data wajib merespons serta menotifikasi insiden maupun permintaan subjek data maksimal dalam **3×24 jam**. Repositori ini menyediakan pelacak SLA terpadu dengan verifikasi integritas audit otomatis.

## Fitur Utama

- **Kalkulator SLA 72 Jam Real-Time**: Mengelompokkan antrean ke band `ON_TRACK`, `WARNING_LT_24H`, `CRITICAL_LT_6H`, `OVERDUE`, dan `CLOSED`.
- **Audit Trail Berantai SHA-256 (`verify-audit`)**: Setiap pembuatan dan perubahan status diikat secara kriptografis ke *hash* event sebelumnya untuk mendeteksi manipulasi log.
- **SQLite Persistence + REST API (`pdp_tracker/`)**: Endpoint `/api/summary`, `/api/incidents`, `/api/dsr`, dan `/api/audit/verify`.
- **Next.js Compliance Dashboard (`web/`)**: Menampilkan ringkasan metrik SLA, daftar tenggat aktif, dan status validitas rantai audit.

## Instalasi

```bash
git clone https://github.com/nazaa-arch/pdp-3x24h-incident-dsr-tracker.git
cd pdp-3x24h-incident-dsr-tracker
```

## Contoh Penggunaan

```bash
# 1. Catat insiden kebocoran data dan permintaan subjek data (DSR)
python -m pdp_tracker.cli add-incident --title "Kebocoran log inferensi LLM" --severity CRITICAL --affected 350
python -m pdp_tracker.cli add-dsr --subject "subjek-8821" --type ERASURE

# 2. Verifikasi integritas rantai audit SHA-256
python -m pdp_tracker.cli verify-audit

# 3. Ekspor laporan kepatuhan Markdown
python -m pdp_tracker.cli export-report --format md --out SLA-Report.md

# 4. Jalankan REST API & dashboard Next.js
python -m pdp_tracker.cli serve --port 8082
cd web && npm install && npm run dev

# 5. Jalankan unit tests
python -m unittest discover -s tests -v
```

## Lisensi

MIT License — lihat [LICENSE](LICENSE).

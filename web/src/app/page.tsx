"use client";

import React, { useEffect, useState } from "react";
import { TrackerSummary, fetchSummary } from "@/lib/trackerTypes";

export default function PDPDashboard() {
  const [summary, setSummary] = useState<TrackerSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchSummary()
      .then(setSummary)
      .catch((err) => setError(String(err)));
  }, []);

  return (
    <main style={{ maxWidth: 960, margin: "0 auto", padding: "32px 20px" }}>
      <h1 style={{ marginBottom: 4 }}>PDP 3×24h Incident & DSR Tracker</h1>
      <p style={{ color: "#94a3b8", marginTop: 0 }}>
        Kepatuhan Tenggat Notifikasi 72 Jam & Jejak Audit SHA-256 (UU PDP & PP 33/2026)
      </p>

      {error ? (
        <div style={{ padding: 14, borderRadius: 8, background: "#2a151b", color: "#fda4af" }}>
          Pastikan API Python berjalan di port 8082 (`python -m pdp_tracker.cli serve`): {error}
        </div>
      ) : null}

      {summary ? (
        <>
          <section style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 24 }}>
            <div style={{ padding: 14, borderRadius: 10, background: "#111827" }}>
              <div>Total Insiden</div>
              <strong style={{ fontSize: 24 }}>{summary.total_incidents}</strong>
            </div>
            <div style={{ padding: 14, borderRadius: 10, background: "#111827" }}>
              <div>Total DSR</div>
              <strong style={{ fontSize: 24 }}>{summary.total_dsr}</strong>
            </div>
            <div style={{ padding: 14, borderRadius: 10, background: "#111827" }}>
              <div>Kasus Overdue</div>
              <strong style={{ fontSize: 24 }}>{summary.overdue_count}</strong>
            </div>
            <div style={{ padding: 14, borderRadius: 10, background: "#111827" }}>
              <div>Audit Chain</div>
              <strong style={{ fontSize: 18 }}>{summary.audit_chain_valid ? "VALID" : "TAMPERED"}</strong>
            </div>
          </section>

          <h2>Antrean Insiden (3×24 Jam)</h2>
          <ul>
            {summary.incidents.map((inc) => (
              <li key={inc.id}>
                <strong>{inc.id}</strong> — {inc.title} [{inc.status}] • {inc.sla_band} ({inc.hours_remaining}j)
              </li>
            ))}
          </ul>

          <h2>Antrean Hak Subjek Data / DSR (3×24 Jam)</h2>
          <ul>
            {summary.dsr_requests.map((dsr) => (
              <li key={dsr.id}>
                <strong>{dsr.id}</strong> — {dsr.subject_ref} ({dsr.request_type}) [{dsr.status}] • {dsr.sla_band} (
                {dsr.hours_remaining}j)
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </main>
  );
}

import type { Metadata } from "next";
import React from "react";

export const metadata: Metadata = {
  title: "PDP 3x24h Incident & DSR Tracker",
  description: "Dasbor kepatuhan SLA 72 jam & jejak audit SHA-256 (UU PDP & PP 33/2026)",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="id">
      <body style={{ margin: 0, fontFamily: "system-ui, sans-serif", background: "#090d16", color: "#f1f5f9" }}>
        {children}
      </body>
    </html>
  );
}

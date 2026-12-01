export type SLABand = "ON_TRACK" | "WARNING_LT_24H" | "CRITICAL_LT_6H" | "OVERDUE" | "CLOSED";

export interface IncidentItem {
  id: string;
  title: string;
  severity: string;
  affected_subjects: number;
  status: string;
  deadline_at: string;
  sla_band: SLABand;
  hours_remaining: number;
  is_overdue: boolean;
}

export interface DSRItem {
  id: string;
  subject_ref: string;
  request_type: string;
  status: string;
  deadline_at: string;
  sla_band: SLABand;
  hours_remaining: number;
  is_overdue: boolean;
}

export interface TrackerSummary {
  total_incidents: number;
  total_dsr: number;
  overdue_count: number;
  critical_lt_6h_count: number;
  audit_chain_valid: boolean;
  audit_events: number;
  incidents: IncidentItem[];
  dsr_requests: DSRItem[];
}

const API_BASE = process.env.NEXT_PUBLIC_PDP_API_URL ?? "http://127.0.0.1:8082";

export async function fetchSummary(): Promise<TrackerSummary> {
  const res = await fetch(`${API_BASE}/api/summary`, { cache: "no-store" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as TrackerSummary;
}

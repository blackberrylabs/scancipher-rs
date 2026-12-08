// Types mirroring scancipher-core's `ScanReport` JSON (models.rs).
// The frontend never reshapes the report: it renders what the
// engine returned and passes it back untouched for exports.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type PqcState = "pqc-ready" | "pqc-hybrid" | "pqc-legacy-name" | "vulnerable" | "n/a";
export type Origin = "first-party" | "dependency";
export type QuantumExposure = "none" | "legacy-only" | "long-lived" | "at-risk";
export type MigrationPriority = "high" | "medium" | "low";
export type DataLifetime = "short" | "long" | "unknown";

export interface Location {
  kind: "code" | "network";
  file?: string;
  line?: number;
  column?: number;
  host?: string;
  port?: number;
}

export interface Evidence {
  kind: "secret" | "pattern";
  type?: string;
  length?: number;
  excerpt?: string;
}

export interface CryptoItem {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  category: string;
  algorithm: string;
  pqc: PqcState;
  origin: Origin;
  location: Location;
  recommendation: string;
  cwe: string | null;
  referential: string | null;
  evidence: Evidence | null;
  migration: string | null;
  data_lifetime: DataLifetime | null;
  migration_priority: MigrationPriority | null;
  breakable_today: boolean;
  alternatives: Array<{ algorithm: string; condition: string; cost: string }>;
}

export interface Summary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  suppressed: number;
}

export interface Quantum {
  exposure: QuantumExposure;
  at_risk: boolean;
  classical_usages: number;
  long_lived_usages: number;
  pqc_ready_usages: number;
  migration_priorities: { high: number; medium: number; low: number };
}

export interface ScanReport {
  schema_version: number;
  id: string;
  timestamp: string;
  target: { type: "code" | "network"; root?: string; host?: string; port?: number };
  scanner: { version: string; rules_version: string; reference_version: string };
  files_scanned: number;
  files_skipped: number;
  items: CryptoItem[];
  summary: Summary;
  quantum: Quantum;
}

export type ExportFormat = "json" | "cbom" | "sarif";

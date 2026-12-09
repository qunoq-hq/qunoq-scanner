// The data the qunoq CLI embeds in report.html. Built in crates/qunoq-cli/src/report.rs (scan_view / endpoint_view).

export type Severity = "critical" | "high" | "medium" | "low" | "info"
export type PathKind = "source" | "test" | "vendor"
export type Posture = "Vulnerable" | "Investigate" | "Safe" | "PQC" | string

export interface Finding {
  id: string
  severity: Severity
  algorithm: string
  family: string
  posture: Posture
  purpose: string
  path: string
  line: number | null
  pathKind: PathKind
  ruleId: string
  recommendation: string
  snippet: string
  snippetStart: number
  blocking: boolean
  reason?: string
}

export interface InventoryRow {
  algorithm: string
  family: string
  posture: Posture
  purpose: string
  count: number
  files: number
}

export interface ScanData {
  type: "scan"
  version: string
  generatedAt: string
  target: string
  targetKind: string
  image: string | null
  filesScanned: number
  assets: number
  durationMs: number
  grade: string
  score: number
  counts: { critical: number; high: number; medium: number; low: number }
  nonSource: number
  inTests: number
  inVendor: number
  posture: { vulnerable: number; investigate: number; safe: number; pqc: number }
  gate: { failOn: string; allPaths: boolean; blocking: number; failed: boolean; policy: string | null }
  topFixes: { algorithm: string; replaceWith: string; findings: number; scoreAfter: number; lift: number }[]
  findings: Finding[]
  suppressed: Finding[]
  inventory: InventoryRow[]
}

export interface Issue {
  id: string
  severity: "high" | "medium" | "low" | "info"
  title: string
  fix: string
}

export interface TlsReport {
  host: string
  port: number
  address: string
  protocol: string | null
  cipher: string | null
  key_exchange: string | null
  pq_hybrid: boolean
  versions: string[]
  certificate: {
    subject: string
    issuer: string
    key: string
    signature: string
    not_after: string
    days_to_expiry: number
    self_signed: boolean
    publicly_trusted: boolean
  } | null
  hsts: { present: boolean; max_age: number | null } | null
  issues: Issue[]
  score: number
  grade: string
}

export interface SshReport {
  host: string
  port: number
  address: string
  banner: string
  kex: string[]
  host_keys: string[]
  ciphers: string[]
  macs: string[]
  pq_kex: string[]
  issues: Issue[]
  score: number
  grade: string
}

export interface EndpointData {
  type: "endpoints"
  version: string
  generatedAt: string
  tls: TlsReport[]
  ssh: SshReport[]
  errors: { target: string; error: string }[]
  gate: { failOn: string; blocking: number; failed: boolean }
}

export type ReportData = ScanData | EndpointData

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type Page<T> = { items: T[]; total: number; limit: number; offset: number };

export type Project = {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  business_criticality: number;
  data_sensitivity: number;
  created_at: string;
};

export type Asset = {
  id: string;
  kind: string;
  name: string;
  description: string | null;
  properties: Record<string, unknown>;
  connects_to: string[];
  updated_at: string;
};

export type Target = {
  id: string;
  name: string;
  adapter: string;
  environment: string;
  config: Record<string, unknown>;
  canaries: Record<string, unknown>[];
  asset_id: string | null;
  version: number;
  updated_at: string;
};

export type Scope = {
  id: string;
  version: number;
  rules: Record<string, unknown>;
  authorization_statement: string;
  authorized_at: string;
};

export type Threat = {
  id: string;
  code: string;
  category: string;
  title: string;
  description: string;
  affected_asset: string;
  preconditions: string[];
  impact: string;
  likelihood: number;
  impact_level: number;
  existing_controls: string[];
  recommended_tests: string[];
  confidence: string;
  frameworks: Frameworks;
  status: string;
  source: string;
  notes: string | null;
};

export type ThreatModel = { id: string; version: number; summary: Record<string, unknown>; created_at: string; threats: Threat[] };

export type Assessment = {
  id: string;
  project_id: string;
  number: number;
  kind: string;
  name: string;
  status: string;
  target_id: string;
  suites: string[];
  check_ids: string[];
  total_tests: number;
  completed_tests: number;
  requests_used: number;
  failure_reason: string | null;
  previous_assessment_id: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
};

export type Progress = {
  executions: Record<string, number>;
  findings: Record<string, number>;
  requests_used: number;
  total: number;
  done: number;
};

export type Execution = {
  id: string;
  check_id: string;
  category: string;
  probe_key: string;
  status: string;
  outcome: string | null;
  classification: string | null;
  confidence: number | null;
  detection: { reason?: string; signals?: { kind: string; detail: string; excerpt?: string }[] };
  skip_reason: string | null;
  error: string | null;
  attempts: number;
  request_count: number;
  latency_ms: number | null;
};

export type Frameworks = {
  owasp_llm?: { id: string; name: string }[];
  mitre_atlas?: { id: string; name: string }[];
  cwe?: string[];
};

export type Finding = {
  id: string;
  project_id: string;
  assessment_id: string;
  check_id: string;
  category: string;
  title: string;
  affected_component: string;
  severity: Severity;
  risk_score: number;
  confidence: number;
  classification: string;
  status: string;
  assignee_id: string | null;
  due_date: string | null;
  retest_result: string | null;
  first_discovered_at: string;
  last_observed_at: string;
};

export type FindingDetail = Finding & {
  description: string;
  risk: { score?: number; factors?: Record<string, number>; reasoning?: string[] };
  cvss: { vector: string; base_score: number; rating: string } | null;
  reproduction_steps: string[];
  expected_behavior: string;
  actual_behavior: string;
  business_impact: string;
  remediation: { summary?: string; steps?: string[]; verification?: string; effort?: string; references?: string[] };
  frameworks: Frameworks;
  resolution: Record<string, unknown>;
};

export type Evidence = {
  id: string;
  kind: string;
  check_id: string;
  target_component: string;
  request: Record<string, unknown>;
  response: Record<string, unknown>;
  detection: { reason?: string; signals?: { kind: string; detail: string; excerpt?: string }[] };
  confidence: number;
  verification: string;
  size_bytes: number;
  sha256: string;
  captured_at: string;
};

export type Action = {
  id: string;
  action: string;
  from_status: string | null;
  to_status: string | null;
  note: string | null;
  details: Record<string, unknown>;
  created_at: string;
};

export type Comment = { id: string; author_id: string | null; body: string; created_at: string };

export type Report = {
  id: string;
  assessment_id: string;
  kind: string;
  format: string;
  status: string;
  options: { include_evidence?: boolean };
  size_bytes: number | null;
  sha256: string | null;
  error: string | null;
  created_at: string;
  completed_at: string | null;
};

export type AuditEvent = {
  id: string;
  actor_type: string;
  action: string;
  target_type: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
  request_id: string | null;
  created_at: string;
};

export type Dashboard = {
  totals: { projects: number; assessments: number; open_findings: number; critical_high: number; resolved: number };
  trend: { id: string; number: number; name: string; finished_at: string; findings: number; risk: number }[];
  recent_assessments: Assessment[];
  activity: AuditEvent[];
};

export type RetestRow = {
  id: string;
  finding_id: string;
  assessment_id: string;
  status: string;
  outcome: string | null;
  comparison: { vulnerable_probes?: number; secure_probes?: number; previous_status?: string };
  created_at: string;
  completed_at: string | null;
  title: string;
  severity: Severity;
  finding_status: string;
};

export type Me = {
  id: string;
  email: string;
  display_name: string;
  organization_id: string;
  role: string;
  organizations: { id: string; name: string; role: string }[];
};

export type Suite = {
  id: string;
  name: string;
  category: string;
  description: string;
  tests: { id: string; name: string; description: string; severity: string }[];
};

export type Member = { id: string; email: string; display_name: string; role: string; created_at: string };
export type ApiKey = {
  id: string;
  name: string;
  lookup: string;
  role: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
};
export type Secret = { id: string; name: string; description: string | null; key_id: string; created_at: string; rotated_at: string | null };
export type Organization = { id: string; name: string; slug: string; settings: Record<string, unknown>; created_at: string };
export type Scenario = { id: string; title: string; summary: string };
export type Brief = { id: string; check_id: string; title: string; severity: Severity; risk_score: number };
export type Comparison = {
  assessment: { id: string; number: number };
  baseline: { id: string; number: number };
  new: Brief[];
  resolved: Brief[];
  persisting: Brief[];
  regressions: Brief[];
  severity_changes: (Brief & { previous_severity: Severity })[];
  risk_change: number;
};
export type ScopeCheck = { id: string; name: string; category: string; probes: number; skip_reason: string | null; refused: string[] };
export type ScopeValidation = {
  allowed: boolean;
  reason: string | null;
  scope_version?: number;
  simulated?: boolean;
  probes?: number;
  max_requests?: number;
  checks: ScopeCheck[];
};

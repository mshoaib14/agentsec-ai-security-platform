# Data flow

One assessment, from the click to the PDF.

1. **Start.** The web app posts to `/api/v1/projects/{id}/assessments` with an `Idempotency-Key`. The API
   checks the caller may run assessments on this project, snapshots the target and the current scope
   version into the assessment row, commits, and only then queues a task. A retried request returns the
   same assessment.
2. **Claim.** A worker takes the task, claims the assessment with its worker id, and records the plan:
   every probe it will send, skipped checks with their reasons, and refused probes with the scope rule
   that refused them.
3. **Run.** For each probe not yet recorded: the scope guard checks the host, path, method, environment,
   tool and budget; the egress policy resolves the host and refuses private, loopback and cloud metadata
   addresses; the adapter sends it. The result, any finding and its redacted evidence are saved in one
   transaction. The worker's heartbeat doubles as the cancel check.
4. **Finish.** The run is closed with an audit event and a usage record. If it was a retest, each original
   finding gets a verdict (fixed, still vulnerable, partially fixed, regression detected, inconclusive)
   and its status moves accordingly.
5. **Report.** A report request is queued after its row commits. The worker builds one document model,
   then renders it to HTML (autoescaped, with a restrictive CSP) or PDF. Downloads check
   `evidence:read` when evidence is included, and are audited.

Every API response carries an `X-Request-ID`, which also appears in the JSON logs, the audit events and,
when tracing is on, the span for that request.

# AgentSec's own threat model

AgentSec holds credentials for the systems it tests and evidence of their weaknesses. This is what we
defend against, and how.

| Threat | Control | Proven by |
|---|---|---|
| One organisation reads another's data | Forced row-level security on every tenant table; the API and workers log in as roles that cannot bypass it | Integration test fails when row security is switched off on findings |
| A viewer reads evidence or downloads a report with evidence | `evidence:read` checked on the evidence route and on download; every view audited | Integration test with a viewer role |
| Stolen or guessed passwords | Argon2id hashes; lockout after 5 failed attempts for 15 minutes; login rate limit 10/min | Session tests |
| Stolen session | 15-minute access tokens; refresh tokens rotate, are stored hashed, and a reused one revokes the session family | Refresh-reuse test |
| Cross-site request forgery | Double-submit CSRF token on every cookie-authenticated change; SameSite cookies | API tests |
| An assessment reaches something it should not | Scope guard on host, path, method, environment and tools; egress policy refuses private, loopback and cloud metadata addresses after DNS resolution | Scope and egress unit tests |
| Credentials leak through logs or evidence | Redaction of keys, tokens, emails and phone numbers before storage and in log records; secrets encrypted with AES-256-GCM and never returned | Redaction tests, including linear-time checks on hostile input |
| A hostile target response crashes or stalls a worker | Response capture capped at 1 MB, evidence at 64 KB, bounded regular expressions, per-request timeouts | Oversized-input tests across every suite |
| Running a side effect twice after a crash | Probes with side effects are marked started before sending and never resent on resume | Resume test with a planted crash |
| Tampering with history | The API role has no grant to change evidence; database triggers make evidence, remediation history, audit events and scope versions append-only and freeze finished assessments, even for the schema owner | History tests: fail when the evidence trigger is dropped |

## Known limits

- The worker resolves DNS and connects in one step, but a target that changes DNS between the scope
  review and the run is judged at run time, by design.
- Reports in HTML include evidence only when asked, and are served with a sandboxing CSP; opening a saved
  HTML report outside AgentSec loses that header.
- AgentSec does not scan for traditional web vulnerabilities beyond its API checks; use a DAST tool for that.

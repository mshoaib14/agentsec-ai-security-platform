# Architecture overview

AgentSec is a modular monolith: one Python codebase serving the API, the workers and the CLI, with a
Next.js web app in front.

```
 Browser ──► Next.js (web) ──/api──► FastAPI (api) ──► PostgreSQL (row-level security)
                                         │                     ▲
                                         ▼                     │
                                       Redis ──► Celery workers ┘ ──► targets (inside the scope only)
                                                 Celery beat (stale-run sweep)
```

| Part | Where | What it owns |
|---|---|---|
| Web app | `frontend/` | Every screen. Talks to the API through its own origin, so session cookies stay first-party. |
| API | `backend/src/agentsec/api/` | Thin routes: validate input, open one database transaction, call a domain function, commit, then queue work. |
| Domains | `backend/src/agentsec/domains/` | The rules: projects, scope, threat models, assessments, findings, retests, reports, organisations. |
| Security engine | `backend/src/agentsec/security_engine/` | Checks, adapters, detectors, scoring, evidence. Knows nothing about FastAPI or the database. |
| Workers | `backend/src/agentsec/workers/` | Run assessments and render reports. PostgreSQL is the source of truth; the queue only says "look at this row". |
| Demo Lab | `backend/src/demo_lab/` | Eight simulated applications, each with a vulnerable and a secure build. |
| CLI | `backend/src/agentsec/cli/` | `agentsec`: the same engine on your machine, or the API with an API key. |

## Tenancy

Every tenant table carries `organization_id`, and PostgreSQL row-level security is forced on all of them,
including for the table owner. The API and workers log in as roles that cannot bypass it
(`agentsec_app`, `agentsec_worker`); each transaction sets `app.current_organization` first. A query that
forgets a filter returns nothing from another organisation rather than leaking it. The integration tests
plant exactly that fault and watch the cross-tenant test fail.

## Durability

- An assessment is claimed with a lease and a heartbeat. A worker that dies leaves a stale run; the sweep
  re-queues it and the next worker resumes from the probes not yet recorded.
- A probe with side effects is marked as started before it is sent. If a worker dies after sending, the
  probe is recorded as interrupted and never sent twice.
- Each probe's result, its finding and its evidence are written in one transaction.
- Evidence, remediation history, audit events and scope versions are append-only, enforced by triggers.
  A finished assessment cannot be edited.

See [data flow](data-flow.md) for one request end to end and [the security engine](security-engine.md)
for how checks run.

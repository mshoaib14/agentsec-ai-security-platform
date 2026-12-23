# API overview

Base path `/api/v1`. The OpenAPI document is at `/api/v1/openapi.json` and interactive docs at
`/api/v1/docs`.

## Authentication

| Client | How |
|---|---|
| Web app | Session cookies from `/auth/login`. Changes need the `X-CSRF-Token` header, copied from the `agentsec_csrf` cookie. |
| CLI and CI | `Authorization: Bearer as_…`, an API key created under Settings. Keys carry a role and an expiry. |

## Errors

Every error has the same shape, and every response an `X-Request-ID` header:

```json
{ "error": { "category": "not_found", "message": "finding not found", "details": {}, "request_id": "…" } }
```

| Category | Status |
|---|---|
| `validation`, `out_of_scope`, `unsafe_target` | 422 (413 for a body over 5 MB) |
| `authentication` | 401 |
| `authorization` | 403 |
| `not_found` | 404 |
| `conflict`, `budget` | 409 |
| `rate_limited` | 429 |
| `target` | 502 |
| `unavailable` | 503 |
| `timeout` | 504 |
| `internal` | 500 |

## Lists

List endpoints take `limit` (default 50, at most 200) and `offset`, and return
`{ "items": [...], "total": n, "limit": n, "offset": n }`.

## Resources

| Area | Routes |
|---|---|
| Auth | `POST /auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/switch-organization`; `GET /auth/me` |
| Organisation | `/organization`, `/organization/members`, `/organization/api-keys`, `/organization/secrets`, `/organization/audit-events` |
| Projects | `/projects`, and under a project: `assets`, `targets`, `targets/{id}/health`, `scope`, `scope/versions`, `scope/validate`, `threat-model`, `threats/{id}`, `demo`, `demo/fix`, `imports` |
| Assessments | `POST /projects/{id}/assessments` (with `Idempotency-Key`); `/assessments/{id}`, `progress`, `cancel`, `executions`, `findings`, `comparison`, `reports` |
| Findings | `/findings` (filter by project, assessment, status, severity, category); `/findings/{id}`, `status`, `assignment`, `comments`, `evidence`, `remediation`, `retests`, `retest` |
| Reports | `/reports`, `/reports/{id}`, `/reports/{id}/download` |
| Catalogue | `/catalog/suites`, `/catalog/tests/{id}`, `/catalog/adapters`, `/demo/scenarios` |
| Overview | `/dashboard`, `/retests` |
| System | `/health`, `/ready` (database reachable), `/metrics` (Prometheus, including queue depth and live workers) |

## Limits

600 requests a minute per caller, 10 logins a minute and 20 registrations an hour per address. Over the
limit returns 429.

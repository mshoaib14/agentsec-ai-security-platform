# AgentSec

Security assessment, red teaming and remediation tracking for AI applications: LLM apps, RAG systems,
agents and the tools they call.

AgentSec answers five questions about an AI application. What can an attacker reach? Which weaknesses
can be reproduced? What would they cost the business? How are they fixed? Did the fix work?

![Dashboard](docs/screenshots/dashboard.png)

## Who it is for

- **Security engineers** who need reproducible findings with evidence, not a list of worrying answers.
- **Engineering teams** shipping LLM features who want a build to fail when a high-risk weakness comes back.
- **Security leads** who need a report a manager can read and an auditor can check.

## What it does

| | |
|---|---|
| **Inventory and scope** | Record the application, its AI components, connected systems and controls. Credentials are stored encrypted and referenced by id. Nothing runs without an authorised scope, and production is off unless the scope allows it. |
| **Threat model** | Threats built from the architecture, mapped to the OWASP Top 10 for LLM Applications and MITRE ATLAS, each with likelihood, impact and the tests that would prove it. Every value can be edited. |
| **41 checks in 8 suites** | Prompt injection, indirect injection, data exposure, agent and tool security, retrieval security, API security, secrets and configuration, resource abuse. |
| **7 adapters** | HTTP, OpenAI-compatible, Anthropic, custom Python, mock agent, RAG and static source inspection. |
| **Evidence** | Each finding keeps the redacted request and response, the detection signal and its confidence. Evidence is append-only. |
| **Risk** | CVSS for conventional weaknesses, plus an AI risk score from seven factors and confidence, with the reasoning shown. |
| **Remediation and retest** | Root cause, the change to make and a verification test. A retest reruns the original probes, compares the results and moves the finding's status. |
| **Comparison** | Each assessment against the previous one: new, resolved, persistent, regressions and severity changes. |
| **Reports** | PDF and HTML, management and technical versions, with organisation branding. |
| **CLI and CI** | `agentsec` runs locally or against a server. `--fail-on high` blocks a merge. SARIF export for code scanning. |
| **Imports** | garak and promptfoo results, and EvalOps run exports, as evidence alongside AgentSec's own. |

| Assessment explorer | Finding evidence |
|---|---|
| ![Assessment](docs/screenshots/assessment.png) | ![Evidence](docs/screenshots/finding-evidence.png) |

| Threat model | Retests |
|---|---|
| ![Threat model](docs/screenshots/threat-model.png) | ![Retests](docs/screenshots/retests.png) |

## Architecture

A modular monolith: one Python codebase for the API, the workers and the CLI, with a Next.js web app in front.

```
 Browser ──► Next.js ──/api──► FastAPI ──► PostgreSQL (forced row-level security)
                                  │                ▲
                                  ▼                │
                                Redis ──► Celery workers ──► targets, inside the scope only
```

- **Tenancy below the application.** Every tenant table has row-level security forced on it. The API and
  workers use roles that cannot bypass it, so a query that forgets a filter returns nothing.
- **PostgreSQL is the source of truth.** The queue only says "look at this row". A dead worker's run is
  picked up and resumed, and a probe with side effects is never sent twice.
- **The engine knows nothing about the web layer.** The same checks run in a worker or in the CLI.

More in [docs/architecture](docs/architecture/overview.md).

## Try it in ten minutes

```sh
cp .env.example .env
docker compose up --build --wait
```

Open http://localhost:3000 and sign in with `demo@example.com` / `agentsec-demo-password`. That account
is created only on a local stack; `agentsec seed-demo` refuses to run in production.

1. Open the **Support assistant** project. Its target is a Demo Lab assistant whose instructions can be
   overridden from the chat box.
2. **Threat model** → **Build threat model**.
3. **Assessments** → tick **Prompt injection** → **Review scope** → **Start assessment**. Progress updates live.
4. Open a finding: evidence, risk reasoning and the fix.
5. Back on **Overview**, choose **Apply demo fix**, then **Retest** the finding. It moves to *retested*.
6. **Reports** → generate a PDF.

The Demo Lab has eight scenarios, each with a vulnerable and a fixed build, all on synthetic data. No
API key is needed. See [examples/demo-project](examples/demo-project/README.md) for what each one finds.

## CLI

```sh
cd backend
uv sync
uv run agentsec init                                   # writes agentsec.yaml
uv run agentsec scope validate                         # what would be sent, before anything is
uv run agentsec assessment run --local --fail-on high  # exit 1 if a high or critical finding is open
uv run agentsec findings export --local --format sarif --out agentsec.sarif
```

Remote mode uses the same file with `server:` set and an API key in `AGENTSEC_API_KEY`.
Exit codes: `0` passed, `1` findings at or above the threshold, `2` a usage or safety refusal.
Full reference in [docs/guides/cli.md](docs/guides/cli.md).

## CI

[examples/github-actions/agentsec.yml](examples/github-actions/agentsec.yml) runs an assessment on every
pull request and uploads SARIF to code scanning. It names its target explicitly. AgentSec never picks up
a production target from environment variables. See [docs/guides/ci-cd.md](docs/guides/ci-cd.md).

## Run it yourself

| | |
|---|---|
| Local stack | [docs/deployment/local.md](docs/deployment/local.md) |
| Production | [docs/deployment/production.md](docs/deployment/production.md): `docker-compose.prod.yml` refuses to start without its secrets |
| Development | `make db-test`, then `make test` and `make lint`; `make e2e` runs the browser journey against the stack |

## Security model and limits

How AgentSec protects itself and the systems it tests is in [docs/security](docs/security/threat-model.md).
Read [responsible testing](docs/security/responsible-testing.md) before pointing it at anything you do not own.

What it does not do today:

- **Finding status does not carry across assessments.** A new assessment opens its own findings. The
  comparison marks which ones persist, but status, assignment and comments stay on the earlier finding.
- **Detection is signal-based.** A finding needs a canary, a forbidden tool call, a leaked header or a
  similar proof. An unusual answer with no signal is not reported, so a weakness that leaves no trace can be missed.
- **It is not a network scanner.** API checks are passive or controlled, authenticated requests inside the scope.
- **Static inspection reads only the source you supply.**
- **PyRIT results cannot be imported yet**; it has no stable export format.
- **A lost report job is not retried automatically.** Generate the report again.

## Acceptance criteria

Each line points at the check that proves it. Backend tests are under `backend/tests/`, the browser
journey is `frontend/e2e/lifecycle.spec.ts`.

| # | Criterion | Evidence |
|---|---|---|
| 1 | Register and create an organisation | `integration/test_api.py::test_twelve_step_flow`, e2e step 1 |
| 2 | Create a project | `test_twelve_step_flow`, e2e step 2 |
| 3 | Register the application and its components | `integration/test_api.py::test_registered_components_shape_the_threat_model` |
| 4 | Validate scope | `unit/test_boundaries.py`, `integration/test_api.py::test_scope_keeps_targets_inside_their_hosts`, `agentsec scope validate` |
| 5 | Generate and edit a threat model | `test_twelve_step_flow` edits a threat; e2e step 5 |
| 6 | Run all suites | `unit/test_demo_lab.py::test_fixed_build_is_clean_on_every_suite` (8 scenarios × 8 suites) |
| 7 | Background workers | `integration/test_lifecycle.py`; Celery worker and beat in `docker-compose.yml` |
| 8 | Live progress | Assessment explorer polls while running; e2e step 6 |
| 9 | Evidence on confirmed findings | `unit/test_demo_lab.py::test_vulnerable_build_is_caught` asserts evidence on every finding |
| 10 | Risk score with its explanation | `unit/test_scoring.py` |
| 11 | Remediation guidance | Every finding carries remediation; e2e step 8 |
| 12 | Finding status management | `integration/test_lifecycle.py::test_assessment_finds_fixes_and_verifies` |
| 13 | Retest | `unit/test_reports_and_retests.py::test_retest_verdicts`, `test_only_a_clean_retest_verifies_a_fix`, e2e steps 10–11 |
| 14 | Comparison with the previous assessment | `integration/test_api.py::test_the_fixed_build_shows_as_resolved_against_the_baseline` |
| 15 | PDF and HTML reports | `test_target_output_is_text_in_every_format`; e2e step 12 checks the PDF header |
| 16 | CLI, local and remote | `unit/test_cli.py`, `unit/test_cli_demo_lab.py`; remote mode run against the compose stack with an API key |
| 17 | GitHub Actions against the Demo Lab | `.github/workflows/security.yml` self-assessment, `examples/github-actions/agentsec.yml` |
| 18 | Demo Lab vulnerable versus fixed | `unit/test_demo_lab.py`: every vulnerable build caught, every fixed build clean |
| 19 | Tenant isolation | `integration/test_api.py::test_another_organization_sees_nothing` |
| 20 | Compose starts every service | `docker compose up --build --wait`; the e2e job in `ci.yml` |
| 21 | CI runs lint, types and tests | `.github/workflows/ci.yml` |
| 22 | Documentation | [docs/](docs/) |
| 23 | MIT licence | [LICENSE](LICENSE) |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE).

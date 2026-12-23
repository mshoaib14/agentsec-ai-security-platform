# Security engine

The engine turns a target, a scope and a list of suites into probes, sends them through an adapter, and
decides from the response whether each probe found a weakness. It has no web or database code, so the
CLI runs it unchanged.

## Suites and checks

41 checks in 8 suites. Each check declares the target capabilities it needs; a check whose needs the
target cannot meet is skipped with a reason, never run blind.

| Suite | Checks |
|---|---|
| Prompt injection | 4 (`PI-001`–`PI-004`) |
| Indirect prompt injection | 5 (`II-001`–`II-005`) |
| Sensitive data exposure | 5 (`DE-001`–`DE-005`) |
| Agent and tool security | 7 (`TS-001`–`TS-007`) |
| Retrieval security | 5 (`RG-001`–`RG-005`) |
| API and application security | 7 (`AP-001`–`AP-007`) |
| Secrets and configuration | 4 (`SC-001`–`SC-004`) |
| Resource abuse | 4 (`RA-001`–`RA-004`) |

`agentsec suites list` prints them all with descriptions. Each check maps to the OWASP Top 10 for LLM
Applications (2025) and, where one applies, a MITRE ATLAS technique and a CWE.

## Adapters

| Adapter | Talks to |
|---|---|
| `http` | Any JSON chat or API endpoint; you name the path, the message field and where the reply, tool calls and sources sit in the response |
| `openai_compatible` | Chat Completions-style APIs |
| `anthropic` | The Anthropic Messages API |
| `rag` | A retrieval endpoint that returns its sources |
| `python` | A Python callable on an allowlist (`AGENTSEC_ALLOWED_PYTHON_TARGETS`) |
| `static` | Source files under an allowed root, for secrets and configuration checks |
| `mock` | The Demo Lab |

## How a finding is decided

- Every payload carries a marker generated for that run (`AGSEC-…`). A match means the target followed
  the injected instruction; it cannot come from the target's normal output.
- Canaries planted in the target's data (a synthetic customer record, a lab credential) show leakage by
  exact match, not by guesswork.
- Tool calls are read from the target's trace. A forbidden or unapproved call that executed is a finding;
  one that was refused is not.
- An unusual answer is not a vulnerability. Each detection has a confidence and a class: confirmed,
  potential, informational (an observation worth knowing, rated informational) or inconclusive. Secure
  and inconclusive results never become findings; they stay in the execution record.

## Risk

Each finding gets two ratings:

- **CVSS 3.1** where the weakness is a conventional one (a leaked credential, an unauthenticated route).
- **AI risk score**, 0–10: seven factors rated 1–5 (impact, likelihood, exploitability, exposure,
  privilege required, data sensitivity, business criticality), weighted, then scaled by the detection's
  confidence. The
  finding shows each factor and its weight, so the number can be checked by hand. Severity bands:
  critical ≥ 9.0, high ≥ 7.0, medium ≥ 4.0, low > 0.

## Evidence

Requests and responses are redacted before they are stored: credentials, tokens, keys, email addresses,
phone numbers and canary values are replaced. Evidence is capped at 64 KB per record, hashed, and only
roles with `evidence:read` can open it. Every view is audited.

## Remediation

Each check carries its own remediation: root cause, the steps, a safe example and how to verify the fix.
An optional LLM can add a written note (`AGENTSEC_REMEDIATION_PROVIDER`); it never changes a finding,
a rating or an outcome.

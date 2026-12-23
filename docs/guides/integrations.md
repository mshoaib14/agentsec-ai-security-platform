# Integrations

## Model providers and HTTP targets

Targets reach your application through adapters: `http` for any JSON endpoint, `openai_compatible` for
Chat Completions-style APIs, `anthropic` for the Messages API, and `rag` for retrieval endpoints. Store
provider keys under **Settings → Secrets** and reference them by name (`api_key_secret`, `auth_secret`).

## Source repositories

The `static` adapter reads source files for the secrets and configuration checks. It only reads under
folders listed in `AGENTSEC_SOURCE_ROOTS`, resolves every path before reading, and skips files over
512 KB and folders such as `node_modules` and `.git`.

## Importing results from other tools

**Integrations → Import results** turns another tool's output into an assessment with findings, deduplicated
against AgentSec's own.

| Tool | File |
|---|---|
| garak | The `.report.jsonl` file from a run |
| promptfoo | The JSON written by `promptfoo eval -o results.json` |
| EvalOps | A run export |
| MCP Integration Hub | An audit export |

The API takes the raw file: `POST /api/v1/projects/{id}/imports?source=garak&target_id=…`. Files over
5 MB are refused.

PyRIT has no stable export format, so it is not supported yet.

## CI/CD

See [CI/CD](ci-cd.md).

## Observability

Set `AGENTSEC_OTEL_EXPORTER_ENDPOINT` to an OTLP/HTTP collector to trace every API request and assessment
run. Prometheus metrics are at `/api/v1/metrics`.

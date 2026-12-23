# CI/CD

Fail a pull request when it introduces a high or critical finding.

The workflow in [`examples/github-actions/agentsec.yml`](../../examples/github-actions/agentsec.yml)
installs the CLI, runs the assessment against your AgentSec server, and uploads SARIF to GitHub code
scanning so findings appear on the pull request.

## Set up

1. Deploy AgentSec, or use a shared instance, and create an API key with the **security engineer** role.
2. In the repository settings, add the key as the secret `AGENTSEC_API_KEY`, and the repository that
   holds AgentSec as the variable `AGENTSEC_REPOSITORY` (`owner/name`).
3. Commit `agentsec.yaml` with `server`, `project.id` and `target.id` filled in. Point the target at a
   staging deployment or a simulated adapter, never at production.
4. Copy the workflow to `.github/workflows/agentsec.yml`.

## Without a server

For a library or a Demo Lab check, run locally in the job instead:

```yaml
- run: agentsec assessment run --local --config agentsec.yaml --fail-on high
```

This repository runs exactly that against its own Demo Lab target in `.github/workflows/security.yml`:
the secure build must pass.

## Choosing the threshold

`--fail-on` takes `critical`, `high`, `medium`, `low` or `informational`. Start at `high`; lower it once
the backlog is clear. Each run counts what it observes: a risk accepted on an earlier assessment is
found again and counted, so fix it or exclude its check in the scope (`excluded_checks`).

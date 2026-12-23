# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Set up

```sh
make db-test                 # once: a local agentsec_test database with its roles
cd backend && uv sync
cd ../frontend && pnpm install
```

See [local deployment](docs/deployment/local.md) for running the stack.

## Before you open a pull request

```sh
make lint                    # ruff, mypy (strict), eslint, tsc
make test                    # pytest and vitest
make e2e                     # the browser journey, when you touch a flow
```

CI runs the same steps, plus the end-to-end test against the compose stack and the security workflow.

## How we write code

- Routes stay thin: validate, call a domain function, commit, then queue work.
- The security engine does not import web or database code.
- Values that tune behaviour live in `backend/src/agentsec/core/constants.py`, named.
- Functions stay small (complexity 8, at most 6 arguments); ruff enforces it.
- A new rule comes with a test that fails when the rule is removed. Say in the pull request how you saw it fail.

## Adding a security check

1. Add the check under `backend/src/agentsec/security_engine/checks/` with its suite, the capabilities it
   needs, its framework mapping, CVSS vector where one applies, and its remediation.
2. Make the Demo Lab able to fail it: extend a scenario's vulnerable build, and make sure the secure build
   passes.
3. Add a detector test with a true positive, a true negative, and a response that looks suspicious but is not.

## Commit messages

Short imperative subject, a body that says why.

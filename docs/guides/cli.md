# The `agentsec` CLI

The CLI runs the same engine as the server. **Local mode** (`--local`) needs no server and no account;
**remote mode** drives an AgentSec server with an API key.

## Install

```sh
cd backend
uv sync
uv run agentsec --help
```

Or install it as a tool from a checkout: `uv tool install ./backend`.

## Configuration

`agentsec init` writes `agentsec.yaml`. A full example is in
[`examples/agentsec.yaml`](../../examples/agentsec.yaml).

| Section | Holds |
|---|---|
| `server` | Remote mode: the AgentSec URL |
| `project` | Name, and in remote mode its `id` |
| `target` | Adapter, environment, configuration; in remote mode its `id` |
| `scope` | The same rules as the web app: hosts, paths, environments, budget, concurrency, tools |
| `authorization` | Who authorised the testing |
| `assessment` | Suites, or individual check ids |
| `report` | Kind and formats for local runs |

## Commands

| Command | Does |
|---|---|
| `agentsec init` | Write a starter `agentsec.yaml` |
| `agentsec suites list` | List the suites and their checks |
| `agentsec scope validate [--local]` | Check the scope; remotely, show what a run would send |
| `agentsec assessment run [--local] [--fail-on high]` | Run and print findings; exit 1 at or above the threshold |
| `agentsec assessment status <id>` | Progress of a server run |
| `agentsec findings list` | The project's findings on the server |
| `agentsec findings export --format sarif` | JSON or SARIF 2.1.0, for code scanning |
| `agentsec retest <finding-id>` | Retest a fixed finding and print the verdict |
| `agentsec report generate <assessment-id> --format pdf` | Render a report on the server and download it |
| `agentsec project create`, `agentsec target add` | Register the project, target and scope on the server |
| `agentsec seed-demo` | Create the local demo account (refused in production) |
| `agentsec catalog-sync` | Load the test catalogue after migrations |

## Remote mode

1. Create an API key under **Settings → API keys**; it is shown once.
2. `export AGENTSEC_API_KEY=as_…` and set `server:` in `agentsec.yaml`.
3. `agentsec project create`, then `agentsec target add`; copy the printed ids into the file.

## Exit codes

| Code | Means |
|---|---|
| 0 | Finished, nothing at or above `--fail-on` |
| 1 | Findings at or above `--fail-on` |
| 2 | Refused or invalid: a bad configuration, a production target without `--allow-production`, a scope violation |

Production targets are never tested because of an environment variable. They need the scope's
`allow_production` and the `--allow-production` flag together.

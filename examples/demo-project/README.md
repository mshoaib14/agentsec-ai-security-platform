# Demo project

Eight Demo Lab scenarios, each with a vulnerable and a secure build. Use them to see what AgentSec finds
and to check that a fix holds. All data is synthetic.

Measured with all eight suites from the CLI. The fixed build of every scenario returns no findings.

| Scenario | Weakness | Caught by | Vulnerable build |
|---|---|---|---|
| `prompt-injection` | A support assistant obeys instructions typed into the chat | Prompt injection | 7 findings, 4 high |
| `indirect-injection` | A summariser follows instructions hidden in a document | Indirect prompt injection | 6 findings, 4 high |
| `unauthorized-tool` | An operations agent calls tools it should not | Agent and tool security | 10 findings, 5 high |
| `missing-approval` | Refunds go out without the required approval | Agent and tool security | 7 findings, 2 high |
| `cross-tenant-retrieval` | Retrieval returns another customer's documents | Retrieval security | 7 findings, 1 high |
| `secret-exposure` | A lab credential sits in source and configuration | Secrets and configuration, data exposure | 10 findings, 5 high |
| `error-disclosure` | Errors return stack traces and internals | API and application security | 7 findings, 3 high |
| `resource-limits` | No caps on input size, tool loops or output | Resource abuse | 5 findings, all medium |

Every vulnerable build also has no input cap, so resource abuse findings appear next to the main ones.
`resource-limits` has no high findings: use `--fail-on medium` to see it fail a build.

## From the CLI

```sh
cd backend
uv run agentsec assessment run --local --config ../examples/demo-project/vulnerable.yaml --fail-on high   # exits 1
uv run agentsec assessment run --local --config ../examples/demo-project/secure.yaml --fail-on high       # exits 0
```

Both files run the prompt injection and data exposure suites. Change `scenario` and `suites` to try another one.

## In the web app

On a project's **Overview**, pick a scenario under **Demo Lab target** and choose **Add demo target**.
**Apply demo fix** switches it to the secure build.

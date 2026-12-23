# Getting started

From nothing to a verified fix in about ten minutes, using the Demo Lab. No API key needed.

## 1. Start AgentSec

```sh
docker compose up --build --wait
```

Open http://localhost:3000. The first start migrates the database, loads the test catalogue and creates
a demo account:

| Email | Password |
|---|---|
| `demo@example.com` | `agentsec-demo-password` |

The demo account exists only on local stacks; `agentsec seed-demo` refuses to run in production.
To start clean instead, choose **Get started** and create your own organisation.

## 2. Look at the target

The demo organisation has one project, **Support assistant**, with a Demo Lab target: a simulated shop
assistant whose instructions can be overridden from the chat box. Its scope is already authorised.
On **Overview**, choose **Review** to see what an assessment would send before anything runs.

## 3. Build the threat model

Open **Threat model** and choose **Build threat model**. Each threat comes from the project's components,
with a likelihood, an impact and its OWASP LLM Top 10 and MITRE ATLAS mappings. Adjust any of them; your
changes are kept.

## 4. Run an assessment

Open **Assessments**, tick **Prompt injection**, choose **Review scope**, then **Start assessment**.
Progress updates live. The run finishes in seconds against the Demo Lab.

## 5. Read a finding

Open a finding. **Evidence** shows the redacted request, the response and the exact signal that proved
it: here, the marker the payload asked the target to echo. **Remediation** gives the fix and how to check it.

## 6. Fix it and prove it

On the project **Overview**, choose **Apply demo fix**: the target switches to its secure build. Back on
the finding, move it to **Fixed**, then **Request retest** on the **Retests** tab. The verdict comes back
**fixed** and the finding moves to **Retested**; close it.

## 7. Report

On the assessment's **Reports** tab, generate a technical or management report as PDF or HTML.

Next: [set up your own project](project-setup.md).

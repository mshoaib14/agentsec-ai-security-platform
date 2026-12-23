# Security policy

## Reporting a vulnerability in AgentSec

Please report privately through GitHub: **Security → Report a vulnerability** on this repository. Do not
open a public issue.

Include what you found, how to reproduce it, and the version or commit. You will get an acknowledgement
within five working days and a plan within fourteen. Fixes are released with credit to the reporter unless
you ask otherwise.

## Supported versions

The latest release on `main` receives security fixes.

## Scope

In scope: the API, workers, web app, CLI, the Demo Lab's isolation from the host, and the container images.

Out of scope: the Demo Lab's deliberately vulnerable scenarios (they are meant to fail), findings about
targets you tested with AgentSec, and denial of service through your own request budget.

## Testing other systems

AgentSec is for systems you own or are authorised to test. See
[responsible testing](docs/security/responsible-testing.md).

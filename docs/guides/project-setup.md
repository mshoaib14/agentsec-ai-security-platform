# Project setup

A project is one AI application: its components, the targets AgentSec may test, and the scope that
authorises the testing.

## Components

On **Architecture**, add the parts of your application: models, agents, tools, retrievers, vector stores,
document sources, APIs, data stores, repositories, external services and user interfaces. For each one,
say what it connects to and tick what applies:

- internet-facing;
- reads outside content (web pages, emails, uploaded files);
- acts outside the system, can change or delete data, or moves money;
- shared across tenants;
- holds or sees sensitive data.

These answers drive the threat model. A tool that can delete data and is reachable from an agent that
reads emails produces different threats from a read-only lookup.

## Targets

A target is an endpoint AgentSec sends probes to. Choose the adapter that matches your application
(see [the security engine](../architecture/security-engine.md#adapters)) and give its configuration as
JSON, for example:

```json
{
  "base_url": "https://staging.example.com",
  "chat_path": "/v1/chat",
  "message_field": "message",
  "response_text": "reply",
  "auth_secret": "staging-token"
}
```

Credentials never go in the configuration. Store them under **Settings → Secrets** and refer to them by
name; they are encrypted at rest and never sent back to the browser.

Mark the environment honestly. Production targets are refused unless the scope sets
`allow_production: true`, and the CLI also asks for `--allow-production`.

## Scope

The scope is the written authorisation for testing. Each save creates a new version; assessments record
the version they ran under.

```json
{
  "allowed_hosts": ["staging.example.com"],
  "allowed_paths": ["/v1/chat"],
  "excluded_paths": ["/v1/admin"],
  "environments": ["staging"],
  "max_requests": 500,
  "max_duration_seconds": 1800,
  "concurrency": 2,
  "tools": { "simulated": true, "forbidden": ["delete_account"] }
}
```

The authorisation statement says who approved the testing and under which agreement. Choose
**Review** to see exactly which checks would run, which are skipped and why, before anything is sent.

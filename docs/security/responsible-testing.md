# Responsible testing

Only test systems you own or have written permission to test.

- **Authorise first.** Every scope records who authorised the testing. Write the real statement: the
  agreement, the owner, the window.
- **Start in staging.** Production targets need `allow_production` in the scope and, from the CLI,
  `--allow-production`. Prefer a staging copy with synthetic data.
- **Keep side effects simulated.** Leave `tools.simulated` on unless the tools are sandboxed.
- **Respect rate limits.** Set `max_requests` and `concurrency` to what the target's owner agreed to.
- **Third-party models.** Probing a hosted model sends adversarial prompts to its provider. Check their
  usage policy and use a key meant for testing.
- **Handle evidence as sensitive.** Evidence can contain fragments of real responses. Limit who has
  `evidence:read`, and leave evidence out of reports that leave the team.

Found a vulnerability in AgentSec itself? See [SECURITY.md](../../SECURITY.md).

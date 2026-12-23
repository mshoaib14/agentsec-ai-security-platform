# Execution isolation

Security tests send hostile input on purpose. These rules keep that input pointed at the target and away
from AgentSec and its network.

## Network

- Every outbound connection goes through one guarded network backend. The host is resolved, and each
  resolved address is checked before connecting: private, loopback, link-local and reserved ranges are
  refused, and so are cloud metadata addresses (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`,
  `fd00:ec2::254`) and names such as `localhost` and `*.internal`.
- A private address is allowed only when its host is listed in `AGENTSEC_TRUSTED_INTERNAL_HOSTS`. Metadata
  addresses are never allowed.
- Plain HTTP is refused unless `AGENTSEC_ALLOW_INSECURE_HTTP` is set.
- The scope then limits hosts and paths. Paths are decoded and normalised first, so `/a/../admin` and
  `/%61dmin` both count as `/admin`.

## Files and code

- The `static` adapter reads only under `AGENTSEC_SOURCE_ROOTS`, resolves symlinks before reading, and caps
  file size and count.
- The `python` adapter calls only functions listed in `AGENTSEC_ALLOWED_PYTHON_TARGETS`.
- No payload is ever passed to a shell, evaluated or written to disk as code.

## Tools

Tool calls in agent targets are simulated unless the scope says otherwise. Forbidden tools, tools needing
approval and admin-only tools come from the scope's tool policy; a check that would make a real external
call without approval is refused, not attempted.

## Budgets

Each run stops at the scope's request budget (at most 2,000) and duration (at most one hour). Each
request times out after 15 seconds. In production compose, workers run read-only, with all Linux
capabilities dropped, `no-new-privileges`, and CPU and memory limits.

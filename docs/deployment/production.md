# Production deployment

`docker-compose.prod.yml` is the reference shape: the same images as local, hardened, with every secret
from the environment. The same settings carry over to Kubernetes or any container platform.

## 1. Build and publish images

```sh
docker build -t registry.example.com/agentsec-backend:1.0.0 backend
docker build -t registry.example.com/agentsec-frontend:1.0.0 \
  --build-arg AGENTSEC_API_URL=http://api:8000 frontend
```

`AGENTSEC_API_URL` is where the web server reaches the API, fixed at build time.

## 2. Configure

Copy `.env.example` to `.env` and fill every value. Compose refuses to start while one is missing, and the
API refuses to start in production with development keys or without secure cookies.

| Setting | Notes |
|---|---|
| Database passwords | One per role: the owner (migrations only), the app and the worker. Set on first start by `scripts/init-roles.sh`. |
| `AGENTSEC_JWT_SECRET` | At least 32 random bytes. Rotating it signs everyone out. |
| `AGENTSEC_MASTER_KEYS`, `AGENTSEC_ACTIVE_KEY_ID` | AES-256 keys by id. Rotate by adding a key and switching the active id; keep old keys until every secret is re-saved. |
| `AGENTSEC_CORS_ORIGINS` | The public web origin. |

Keep `.env` in your secret store, not in git.

## 3. Run

```sh
AGENTSEC_IMAGE=registry.example.com/agentsec-backend \
AGENTSEC_WEB_IMAGE=registry.example.com/agentsec-frontend \
AGENTSEC_VERSION=1.0.0 \
docker compose -f docker-compose.prod.yml --env-file .env up -d --wait
```

Put TLS in front of the web app (a load balancer or reverse proxy); cookies are `Secure`-only, so plain HTTP
sign-in will not work. Only the web app needs to be reachable; the API is reached through it.

## What the hardened compose does

- API, workers, scheduler and web app run read-only, as non-root users, with every Linux capability
  dropped and `no-new-privileges`.
- Workers have CPU and memory limits and scale with `AGENTSEC_WORKERS`.
- Redis requires a password; PostgreSQL and Redis are not published outside the compose network.
- Migrations run in a one-off container as the schema owner; the API and workers never hold that login.

## Operating

| Need | Where |
|---|---|
| Liveness, readiness | `/api/v1/health`, `/api/v1/ready` |
| Metrics | `/api/v1/metrics`: request rate and latency by route, queued assessments, workers seen in the last two minutes |
| Traces | `AGENTSEC_OTEL_EXPORTER_ENDPOINT` to an OTLP/HTTP collector |
| Logs | JSON on stdout, with request ids, redacted |
| Upgrades | Deploy new images; `migrate` runs before the API starts |
| Backups | Back up PostgreSQL. Redis holds only the queue; an assessment whose message is lost is re-queued by the stale-run sweep. A lost report job leaves the report queued; request it again. |

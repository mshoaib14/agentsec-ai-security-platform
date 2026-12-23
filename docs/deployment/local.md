# Local deployment

## With Docker

```sh
docker compose up --build --wait
```

| Service | URL or role |
|---|---|
| Web app | http://localhost:3000 |
| API | http://localhost:8000/api/v1/docs |
| Worker, scheduler | Background; `docker compose logs -f worker` |
| PostgreSQL, Redis | Internal to the compose network |

The `migrate` service runs first: migrations, the test catalogue, then the demo account
(`demo@example.com` / `agentsec-demo-password`). It is safe to rerun.

If port 8000 or 3000 is taken, set `AGENTSEC_API_PORT` or `AGENTSEC_WEB_PORT`. For tracing, start the
`observability` profile and point the services at it:

```sh
AGENTSEC_OTEL_EXPORTER_ENDPOINT=http://jaeger:4318 docker compose --profile observability up --build --wait
```

Traces appear at http://localhost:16686.

## Without Docker

Needs Python 3.13 with `uv`, Node 24 with `pnpm`, PostgreSQL 16 or later, and Redis.

```sh
createdb agentsec
psql -d agentsec -f backend/scripts/init-db.sql      # roles; run as a superuser

cd backend
uv sync
export AGENTSEC_DATABASE_URL=postgresql+asyncpg://agentsec_app:agentsec_app@localhost:5432/agentsec
export AGENTSEC_WORKER_DATABASE_URL=postgresql+asyncpg://agentsec_worker:agentsec_worker@localhost:5432/agentsec
export AGENTSEC_MIGRATION_DATABASE_URL=postgresql+asyncpg://agentsec_owner:agentsec_owner@localhost:5432/agentsec
uv run alembic upgrade head && uv run agentsec catalog-sync && uv run agentsec seed-demo
uv run uvicorn agentsec.api.app:create_app --factory --port 8000
uv run celery -A agentsec.workers.celery_app worker      # in a second terminal
uv run celery -A agentsec.workers.celery_app beat        # in a third

cd ../frontend
pnpm install && pnpm dev
```

## Tests

```sh
make db-test          # once: creates agentsec_test with its roles
make test             # backend and frontend
make e2e              # the full journey in a browser, against the compose stack
```

## Troubleshooting

| Symptom | Cause |
|---|---|
| Assessment stays queued | No worker running, or Redis unreachable. Check `docker compose logs worker`. |
| `permission denied for table …` | The database was created without `init-db.sql`, or migrations ran as the wrong role. |
| Login returns 429 | Five failed attempts lock the account for 15 minutes. |
| Every target check says "refused" | The target is outside the scope: compare the host and environment with the scope rules. |

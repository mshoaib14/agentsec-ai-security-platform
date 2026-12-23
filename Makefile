.PHONY: up down logs test test-backend test-frontend lint e2e demo db-test

up: ## Build and start the full stack on http://localhost:3000
	docker compose up --build --detach --wait

down:
	docker compose down

logs:
	docker compose logs --follow api worker

lint:
	cd backend && uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy src
	cd frontend && pnpm lint && pnpm typecheck

db-test: ## Create the test database once (needs a local PostgreSQL superuser)
	createdb agentsec_test 2>/dev/null || true
	psql -d agentsec_test -v ON_ERROR_STOP=1 -f backend/scripts/init-db.sql

test: test-backend test-frontend

test-backend:
	cd backend && uv run pytest tests

test-frontend:
	cd frontend && pnpm test

e2e: up ## The 12-step journey in a real browser against the running stack
	cd frontend && pnpm e2e

demo: ## Assess the Demo Lab from the CLI, no server needed
	cd backend && uv run agentsec assessment run --local --config ../examples/agentsec.yaml --fail-on high

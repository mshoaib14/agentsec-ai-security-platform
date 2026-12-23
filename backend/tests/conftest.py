"""Shared test setup. Integration tests need PostgreSQL with scripts/init-db.sql applied to agentsec_test."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATABASE = os.environ.get("AGENTSEC_TEST_DATABASE", "agentsec_test")
HOST = os.environ.get("AGENTSEC_TEST_DB_HOST", "localhost:5432")


def url(role: str) -> str:
    return f"postgresql+asyncpg://{role}:{role}@{HOST}/{DATABASE}"


os.environ.setdefault("AGENTSEC_ENVIRONMENT", "test")
os.environ.setdefault("AGENTSEC_DATABASE_URL", url("agentsec_app"))
os.environ.setdefault("AGENTSEC_WORKER_DATABASE_URL", url("agentsec_worker"))
os.environ.setdefault("AGENTSEC_MIGRATION_DATABASE_URL", url("agentsec_owner"))


def migrate() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT, check=True, capture_output=True)

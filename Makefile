.PHONY: deps dev up down migrate run test lint typecheck top gc-now verify-store

deps:
	uv sync

# start dependency containers for local dev (postgres, redis only — Ollama
# is expected to run natively on the host at :11434; `make up` runs the
# fully containerized stack, ollama included, via the `full` profile)
dev:
	docker compose up -d postgres redis

up:
	docker compose --profile full up -d --build

down:
	docker compose down

migrate:
	uv run alembic -c db/alembic.ini upgrade head

run:
	uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

test:
	uv run pytest

lint:
	uv run ruff check .
	uv run lint-imports

typecheck:
	uv run mypy .

top:
	curl -s http://127.0.0.1:8000/metrics

gc-now:
	uv run python -m storage.gc

verify-store:
	uv run python -m storage.verify_store

PYTHON ?= python

.PHONY: up down migrate api web test lint

up:
	docker compose up -d

down:
	docker compose down

migrate:
	cd backend && $(PYTHON) -m alembic upgrade head

api:
	cd backend && $(PYTHON) -m uvicorn app.main:app --reload --port 8000

web:
	cd frontend && npm run dev

test:
	cd backend && $(PYTHON) -m pytest
	cd frontend && npm test

lint:
	cd backend && $(PYTHON) -m ruff check . && $(PYTHON) -m ruff format --check .
	cd frontend && npm run lint

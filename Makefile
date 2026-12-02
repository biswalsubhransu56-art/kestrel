.PHONY: check test fmt eval up down demo logs doctor

PY ?= python

check:
	ruff check src tests
	ruff format --check src tests
	mypy
	bandit -q -r src -ll -c pyproject.toml

test:
	$(PY) -m pytest

fmt:
	ruff format src tests
	ruff check --fix src tests

eval:
	kestrel eval --details

up:
	docker compose up --build -d

down:
	docker compose down

demo:
	docker compose --profile demo run --rm seed

logs:
	docker compose logs -f api worker

doctor:
	docker compose run --rm api kestrel doctor

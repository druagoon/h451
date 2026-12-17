SHELL := bash

.PHONY: sync
sync:
	uv sync

.PHONY: build
build:
	uv run h451 build

.PHONY: validate
validate:
	uv run h451 validate

.PHONY: fix
fix:
	uv run ruff check --fix
	uv run ty check --fix

.PHONY: format
format:
	uv run isort .
	uv run ruff format

.PHONY: lint
lint:
	uv run isort --check --diff .
	uv run ruff check
	uv run ruff format --check

.PHONY: typecheck
typecheck:
	uv run ty check

.PHONY: test
test:
	uv run pytest -v

.PHONY: check
check: lint typecheck test

.PHONY: resample
resample:
	@echo "Resampling icons..."
	./scripts/resample.sh

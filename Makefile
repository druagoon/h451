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

.PHONY: fmt-markdown
fmt-markdown:
	rumdl check --fix && rumdl fmt

.PHONY: fmt-toml
fmt-toml:
	taplo fmt

.PHONY: fmt-yaml
fmt-yaml:
	ryl format .

.PHONY: fmt
fmt:
	uv run isort .
	uv run ruff format

.PHONY: fmt-all
fmt-all: fmt fmt-markdown fmt-toml fmt-yaml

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

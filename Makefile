# One entry point for both packages. Needs Node >= 22.12 and Python >= 3.10 with the dev extra installed
# (`make setup` does both installs). Override the interpreter with `make test PYTHON=.venv/bin/python`.

PYTHON ?= python3
TS := packages/typescript
PY := packages/python

.PHONY: help setup test test-ts test-py lint typecheck examples docs coverage clean

help:
	@echo "make setup      install both packages with their dev dependencies"
	@echo "make test       run both test suites"
	@echo "make lint       dependency rule (both languages), ruff, generated-file freshness"
	@echo "make typecheck  tsc for src, tests, examples and scripts"
	@echo "make examples   run every example and both showcases"
	@echo "make docs       regenerate docs/api-*.md and ai-rules/"
	@echo "make coverage   run both suites with coverage"

setup:
	cd $(TS) && npm ci
	cd $(PY) && $(PYTHON) -m pip install -e ".[dev]"

test: test-ts test-py

test-ts:
	cd $(TS) && npm test

test-py:
	cd $(PY) && $(PYTHON) -m pytest

typecheck:
	cd $(TS) && npm run typecheck

lint:
	cd $(TS) && npm run lint:arch
	cd $(PY) && lint-imports
	cd $(PY) && ruff check .
	$(PYTHON) ai-rules/generate.py --check

examples:
	cd $(TS) && npm run examples
	cd $(PY) && $(PYTHON) scripts/run_examples.py

docs:
	cd $(TS) && npm run docs:api
	cd $(PY) && PYTHONPATH=src $(PYTHON) scripts/generate_api_docs.py
	$(PYTHON) ai-rules/generate.py

coverage:
	cd $(TS) && npm run test:coverage
	cd $(PY) && $(PYTHON) -m pytest -m "not timing" --cov --cov-report=term-missing:skip-covered

clean:
	rm -rf $(TS)/dist $(TS)/coverage $(PY)/build $(PY)/dist $(PY)/htmlcov $(PY)/.coverage
	find . -name __pycache__ -type d -not -path "*/node_modules/*" -prune -exec rm -rf {} +

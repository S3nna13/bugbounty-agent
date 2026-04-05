.PHONY: install test test-cov lint format typecheck docker-build docker-up clean help-cli

install:
	uv pip install -e ".[dev]"

test:
	pytest tests/unit -v --tb=short

test-cov:
	pytest tests/unit -v --tb=short --cov=BUGBOUNTY_AGENT --cov-report=html --cov-report=term-missing --cov-fail-under=70

lint:
	ruff check BUGBOUNTY_AGENT/ tests/

format:
	ruff format BUGBOUNTY_AGENT/ tests/

typecheck:
	mypy BUGBOUNTY_AGENT/ --ignore-missing-imports

docker-build:
	docker compose build

docker-up:
	docker compose up -d

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	rm -rf .pytest_cache htmlcov .mypy_cache .ruff_cache

help-cli:
	python -m BUGBOUNTY_AGENT --help

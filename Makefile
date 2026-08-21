.PHONY: lint typecheck security audit qa install test demo scan clean

install:
	pip install -e ".[dev]"

test:
	python -m pytest

demo:
	python -m cra_in_a_box.cli demo --out ./run

# Both of these exit non-zero on a finding, which is the point: they belong in
# CI, not in an annual review.
scan: demo
	python -m cra_in_a_box.cli sbom coverage --sbom ./run/sbom-2.3.0.cdx.json || true
	python -m cra_in_a_box.cli scan \
		--sbom ./run/sbom-2.3.0.cdx.json \
		--feed ./run/advisories.json \
		--fleet ./run/fleet.json \
		--vex ./run/vex.openvex.json || true

clean:
	rm -rf run build dist .pytest_cache **/__pycache__ *.egg-info

# --------------------------------------------------------------- quality gate
# `make qa` is what CI runs. Everything in it fails the build; nothing in it
# prints a warning and continues, because a warning nobody must act on is a
# warning nobody reads.

lint:
	python -m ruff check src tests

typecheck:
	python -m mypy

security:
	python -m bandit -q -r src
	python -m pip_audit --progress-spinner off

cover:
	python -m pytest --cov --cov-report=term-missing

qa: lint typecheck security cover

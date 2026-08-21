.PHONY: install test demo scan clean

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

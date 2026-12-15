.PHONY: verify

verify:
	python3 -m ruff check .
	python3 -m ruff format --check .
	python3 -m mypy src
	python3 -m pytest
	python3 scripts/check_measure.py
	python3 scripts/public_samples.py

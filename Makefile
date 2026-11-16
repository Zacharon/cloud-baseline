# Thin wrapper. Everything real is in demo.py, which is also what CI runs.
# Run these with the virtual environment active (see README, "Run it offline").

PYTHON ?= python

.PHONY: demo json test

demo:
	$(PYTHON) demo.py

json:
	$(PYTHON) demo.py --json

test:
	$(PYTHON) -m pytest

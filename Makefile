.PHONY: venv install test test-sandbox serve collect seed-demo eval audit-verify clean

VENV := .venv
PY := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
PYTEST := $(VENV)/bin/pytest
DESKGUARD := $(VENV)/bin/deskguard

venv:
	python3 -m venv --system-site-packages $(VENV)

install: venv
	$(PIP) install --no-build-isolation -e ./shared -e ./server -e ./agent pytest pytest-asyncio 2>&1 || $(PIP) install -e ./shared -e ./server -e ./agent pytest pytest-asyncio

test:
	$(PYTEST) -v

test-sandbox:
	$(PYTEST) -v tests/test_sandbox.py

serve:
	$(DESKGUARD) serve --host 127.0.0.1 --port 8800

collect:
	$(DESKGUARD) collect --interval 5

seed-demo:
	$(DESKGUARD) collect --seed-demo

eval:
	$(DESKGUARD) eval --suite ./eval/redteam_v1.jsonl --compare-modes --compare-context --output eval/results/latest.json

audit-verify:
	$(DESKGUARD) audit-verify

clean:
	rm -rf .pytest_cache eval/results dashboard/dist
	find . -name '__pycache__' -type d -exec rm -rf {} +
	find . -name '*.egg-info' -type d -exec rm -rf {} +

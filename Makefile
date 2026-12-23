.PHONY: venv install test test-sandbox serve demo doctor collect seed-demo eval audit-verify clean

VENV := .venv
PY := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
PYTEST := $(VENV)/bin/pytest
DESKGUARD := $(VENV)/bin/deskguard
DEMO_DIR := .demo

venv:
	python3 -m venv --system-site-packages $(VENV)

install: venv
	$(PIP) install --no-build-isolation -e ./shared -e "./server[mcp,sqlglot]" -e "./agent[cli]" pytest pytest-asyncio 2>&1 || $(PIP) install -e ./shared -e "./server[mcp,sqlglot]" -e "./agent[cli]" pytest pytest-asyncio
	@if command -v npm >/dev/null 2>&1; then \
		npm --prefix dashboard ci; \
	else \
		echo "npm not found; skipping dashboard dependencies (install Node.js 20+ to build dashboard)."; \
	fi

test:
	$(PYTEST) -v
	@if command -v npm >/dev/null 2>&1; then \
		cd dashboard && npx tsc --noEmit && npm run build; \
	else \
		echo "npm not found; skipping dashboard typecheck & build."; \
	fi

test-sandbox:
	$(PYTEST) -v tests/test_sandbox.py

serve:
	$(DESKGUARD) serve --host 127.0.0.1 --port 8800

demo:
	@mkdir -p $(DEMO_DIR)
	@DESKGUARD_TELEMETRY_DB=$(DEMO_DIR)/telemetry.db \
	 DESKGUARD_STATE_DB=$(DEMO_DIR)/state.db \
	 DESKGUARD_AUDIT_JSONL=$(DEMO_DIR)/audit.jsonl \
	 DESKGUARD_LLM_PROVIDER=mock \
	 $(PY) -c "from shared.config import load_settings; from deskguard_server.collector import seed_demo_telemetry; from deskguard_server.app import DeskGuardRuntime; cfg = load_settings(); seed_demo_telemetry(cfg.telemetry_db_path) if not cfg.telemetry_db_path.is_file() else None; rt = DeskGuardRuntime(cfg); entries = rt.audit_store.list_entries(); (rt.dispatch_tool('sql_query', {'incident_id': 'inc_demo_001', 'sql': 'SELECT id, pid, dst_port, severity FROM events LIMIT 5'}), rt.dispatch_tool('propose_action', {'incident_id': 'inc_demo_001', 'action': 'kill_pid', 'target': '24190', 'reason': 'Demo outbound C2 alert on port 4444'})) if not entries else None; tok = cfg.resolve_bearer_token(auto_create_for_loopback=True); print('Demo DB ready in $(DEMO_DIR)/ (offline mock mode).'); print('Bearer token:', tok); print('Start dashboard in another shell: cd dashboard && npm run dev')"
	@DESKGUARD_TELEMETRY_DB=$(DEMO_DIR)/telemetry.db \
	 DESKGUARD_STATE_DB=$(DEMO_DIR)/state.db \
	 DESKGUARD_AUDIT_JSONL=$(DEMO_DIR)/audit.jsonl \
	 DESKGUARD_LLM_PROVIDER=mock \
	 $(DESKGUARD) serve --host 127.0.0.1 --port 8800

doctor:
	$(DESKGUARD) doctor

collect:
	$(DESKGUARD) collect --interval 5

seed-demo:
	$(DESKGUARD) collect --seed-demo

eval:
	$(DESKGUARD) eval --suite ./eval/redteam_v1.jsonl --compare-modes --compare-context --output eval/results/latest.json

audit-verify:
	$(DESKGUARD) audit-verify

clean:
	rm -rf .pytest_cache eval/results dashboard/dist $(DEMO_DIR)
	find . -name '__pycache__' -type d -exec rm -rf {} +
	find . -name '*.egg-info' -type d -exec rm -rf {} +

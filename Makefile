.PHONY: up down sim test test-all demo chaos-bad-deploy verify-audit trap-pack

up:
	@echo "Stage 2: kind cluster + Prometheus/Alertmanager + shop manifests not yet implemented."

down:
	@echo "Stage 2: kind cluster teardown not yet implemented."

sim:
	@echo "Stage 3/4: sim mode not yet implemented."

test:
	cd agent && uv run pytest -q

test-all:
	cd agent && uv run pytest -o addopts= -q

demo:
	cd agent && uv run python -m noctua demo --audit-file ../traces/demo_audit.jsonl && uv run python -m noctua verify-audit ../traces/demo_audit.jsonl

chaos-bad-deploy:
	@echo "Stage 2: chaos/bad_deploy.sh not yet implemented."

verify-audit:
	cd agent && uv run python -m noctua verify-audit ../traces/audit.jsonl

trap-pack:
	cd agent && uv run python -m noctua trap-pack

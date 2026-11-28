.PHONY: up down sim test demo chaos-bad-deploy verify-audit

up:
	@echo "Stage 2: kind cluster + Prometheus/Alertmanager + shop manifests not yet implemented."

down:
	@echo "Stage 2: kind cluster teardown not yet implemented."

sim:
	@echo "Stage 3/4: sim mode not yet implemented."

test:
	cd agent && uv run pytest -q

demo:
	@echo "Stage 7: unattended demo sequence not yet implemented."

chaos-bad-deploy:
	@echo "Stage 2: chaos/bad_deploy.sh not yet implemented."

verify-audit:
	cd agent && uv run python -m noctua verify-audit ../traces/audit.jsonl

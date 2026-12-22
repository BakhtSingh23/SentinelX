.PHONY: help up down build logs ps migrate pcap-sample verify-zeek test test-local \
        demo demo-watch demo-status demo-down alerts incidents ml-train ml-metrics bench reset clean

COMPOSE = docker compose
DEMO_COMPOSE = $(COMPOSE) -f docker-compose.yml -f docker-compose.demo.yml
API = http://localhost:8000

help:
	@echo "SentinelX targets"
	@echo "  make demo         build and start the full platform plus the staged lab attack"
	@echo "  make demo-watch   follow the attacker, rule worker, correlation and ingestor logs"
	@echo "  make demo-status  show alert and incident counts for the running demo"
	@echo "  make alerts       print the newest alerts as JSON from the API"
	@echo "  make incidents    print the incidents the demo produced, with risk scores"
	@echo "  make up           start the platform (attacker armed but idle)"
	@echo "  make test         run the pytest suite in a throwaway backend container"
	@echo "  make test-local   run the pytest suite on the host (no Docker needed)"
	@echo "  make verify-zeek  compare Zeek flow counts against tshark on the sample PCAP"
	@echo "  make ml-train     build the dataset, train and evaluate the detection models"
	@echo "  make ml-metrics   print the stored metrics for the newest model version"
	@echo "  make bench        measure parse + rule throughput (no stack needed)"
	@echo "  make reset        stop everything and delete volumes (clean slate)"

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

build:
	$(COMPOSE) build

logs:
	$(COMPOSE) logs -f --tail=100

ps:
	$(COMPOSE) ps

migrate:
	$(COMPOSE) exec backend alembic upgrade head

pcap-sample:
	python scripts/generate_test_pcaps.py

verify-zeek:
	$(COMPOSE) exec sensor python3 /app/scripts/verify_zeek_vs_tshark.py --pcap /app/lab/pcaps/phase1_sample.pcap

# Runs in a throwaway container, so it works on a fresh clone with no stack up.
test:
	$(COMPOSE) run --rm --no-deps backend pytest -v

# Same suite on the host, for environments without a Docker daemon.
test-local:
	cd backend && PYTHONPATH=.:../shared python -m pytest -v

# The showpiece. Starts the platform, then the attacker container runs the staged
# chain: recon -> SSH brute force -> successful login -> C2 beaconing -> exfiltration.
demo:
	$(DEMO_COMPOSE) up -d --build
	@echo ""
	@echo "SentinelX is starting. The attack begins about 25 seconds in."
	@echo "  API:      $(API)/docs"
	@echo "  Follow:   make demo-watch"
	@echo "  Counts:   make demo-status"

demo-watch:
	$(DEMO_COMPOSE) logs -f --tail=50 attacker rule-worker correlation-worker ingestor

demo-status:
	@echo "== alerts =="
	@curl -fsS $(API)/api/v1/alerts/summary | python3 -m json.tool || echo "API not ready"
	@echo "== zeek events =="
	@curl -fsS $(API)/api/v1/events/summary | python3 -m json.tool || echo "API not ready"

alerts:
	@curl -fsS "$(API)/api/v1/alerts?limit=20" | python3 -m json.tool

incidents:
	@curl -fsS "$(API)/api/v1/incidents?limit=20" | python3 -m json.tool

demo-down:
	$(DEMO_COMPOSE) down

# Runs on the host: needs scikit-learn, pandas and joblib (pip install -e "backend[ml]").
ml-train:
	PYTHONPATH=.:shared python -m ml.train --sessions $${SESSIONS:-14}

# Parse + rule throughput on this machine. No stack needed.
bench:
	PYTHONPATH=.:shared python scripts/bench_detection.py

ml-metrics:
	@latest=$$(ls -1d ml/artifacts/*/ | sort | tail -1); \
	echo "$$latest"; python3 -c "import json,sys; d=json.load(open('$${latest}metrics.json')); print(json.dumps({'version': d['version'], 'split': d['split'], 'models': {k: (v if k=='isolation_forest' else {'per_class': v['per_class']}) for k,v in d['models'].items()}}, indent=2))"

reset:
	$(COMPOSE) down -v --remove-orphans

clean: reset

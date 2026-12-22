.PHONY: up down build logs test ps demo pcap-sample verify-zeek migrate clean

COMPOSE = docker compose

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

test:
	$(COMPOSE) exec backend pytest -v

demo:
	$(COMPOSE) -f docker-compose.yml -f docker-compose.demo.yml up -d --build

clean:
	$(COMPOSE) down -v --remove-orphans

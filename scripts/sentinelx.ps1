param(
    [Parameter(Position = 0)]
    [ValidateSet("up", "down", "build", "logs", "ps", "migrate", "pcap-sample", "verify-zeek", "test", "demo", "clean")]
    [string]$Command = "up"
)

$ErrorActionPreference = "Stop"

switch ($Command) {
    "up"          { docker compose up -d --build }
    "down"        { docker compose down }
    "build"       { docker compose build }
    "logs"        { docker compose logs -f --tail=100 }
    "ps"          { docker compose ps }
    "migrate"     { docker compose exec backend alembic upgrade head }
    "pcap-sample" { python scripts/generate_test_pcaps.py }
    "verify-zeek" { docker compose exec sensor python3 /app/scripts/verify_zeek_vs_tshark.py --pcap /app/lab/pcaps/phase1_sample.pcap }
    "test"        { docker compose exec backend pytest -v }
    "demo"        { docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --build }
    "clean"       { docker compose down -v --remove-orphans }
}

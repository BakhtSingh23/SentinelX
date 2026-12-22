"""Lab attacker container stub (Phase 1). Full multi-stage attack runner arrives in Phase 2/demo."""

from __future__ import annotations

import logging
import os
import sys
import time

from sentinelx_shared.ip_guards import LabTargetViolation, assert_in_lab_subnets

logging.basicConfig(level=logging.INFO, format="%(asctime)s [attacker] %(message)s")
logger = logging.getLogger("attacker")


def main() -> None:
    target = os.getenv("LAB_VICTIM_IP", "172.28.20.10")
    allowed = os.getenv("LAB_ALLOWED_CIDRS", "172.28.10.0/24,172.28.20.0/24")
    try:
        verified = assert_in_lab_subnets(target, allowed)
    except LabTargetViolation as exc:
        logger.error("SAFETY ABORT: %s", exc)
        sys.exit(2)

    logger.info("Attacker container armed strictly for lab target %s (idle until invoked).", verified)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()

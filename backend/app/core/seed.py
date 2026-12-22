"""Idempotent creation of the initial Admin and Analyst accounts.

Runs once at startup. Seeding is deliberately conservative:

* an existing username is never modified, so a changed password survives a restart;
* in a non-development environment the shipped placeholder passwords are refused
  outright rather than quietly creating an admin account with a known password.
"""

from __future__ import annotations

import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import hash_password
from app.models.base import UserRole
from app.models.tables import Asset, User

logger = logging.getLogger("sentinelx.seed")

PLACEHOLDER_PASSWORDS = {
    "change_me_admin_password",
    "change_me_analyst_password",
}


def _email_for(username: str) -> str:
    return f"{username}@sentinelx.local"


def seed_initial_users(db: Session, settings: Settings) -> list[str]:
    """Create missing seed accounts. Returns the usernames created."""
    seeds = [
        (settings.initial_admin_username, settings.initial_admin_password, UserRole.ADMIN),
        (settings.initial_analyst_username, settings.initial_analyst_password, UserRole.ANALYST),
    ]

    created: list[str] = []
    for username, password, role in seeds:
        if not username or not password:
            continue
        if password in PLACEHOLDER_PASSWORDS and not settings.is_development:
            logger.error(
                "Refusing to seed %s: the placeholder password is still set. "
                "Set INITIAL_%s_PASSWORD in .env.",
                username,
                role.value.upper(),
            )
            continue

        existing = db.scalar(select(User).where(func.lower(User.username) == username.lower()))
        if existing is not None:
            continue

        db.add(
            User(
                username=username,
                email=_email_for(username),
                password_hash=hash_password(password, rounds=settings.bcrypt_rounds),
                role=role,
                is_active=True,
            )
        )
        created.append(username)

    if created:
        db.commit()
        logger.info("Seeded accounts: %s", ", ".join(created))
    return created


def seed_lab_assets(db: Session, settings: Settings) -> list[str]:
    """Register the lab hosts as assets so risk scoring has a real criticality.

    Without this every host would default to criticality 3 and the asset component
    of the risk score would carry no information.
    """
    seeds = [
        (settings.lab_victim_ip, "victim-lab", "lab", 5, ["crown-jewel", "lab"]),
        (settings.lab_attacker_ip, "attacker-lab", "lab", 1, ["adversary-simulator", "lab"]),
        ("172.28.10.20", "benign-lab", "lab", 2, ["background-traffic", "lab"]),
    ]
    created: list[str] = []
    for ip, hostname, zone, criticality, tags in seeds:
        if not ip:
            continue
        if db.scalar(select(Asset).where(Asset.ip == ip)) is not None:
            continue
        db.add(Asset(ip=ip, hostname=hostname, zone=zone, criticality=criticality, tags=tags))
        created.append(ip)
    if created:
        db.commit()
        logger.info("Seeded lab assets: %s", ", ".join(created))
    return created

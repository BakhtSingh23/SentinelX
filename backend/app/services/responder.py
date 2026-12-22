"""Block-IP response actions: proposed by an analyst, approved by an admin, then applied.

Two properties this module is built around.

Nothing touches a network on the analyst's say-so. A block is a row with status
pending_approval; a second person with the admin role approves it, and only then does a
driver write anything. The approval is recorded with the approver's user id, because the
audit trail is the point of having the step at all.

The blast radius is the lab. Every target is validated against the configured lab CIDRs
before the row is created and again before execution, so a mistyped or malicious IP
cannot turn an incident response into an outage on a real network.

The shipped driver writes an atomic JSON blocklist that an enforcing gateway reads
(lab/firewall/apply.sh renders it into nftables rules). Swapping in a firewall API means
implementing two methods; the approval and audit logic does not change.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from sentinelx_shared.ip_guards import LabTargetViolation, assert_in_lab_subnets
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.base import IncidentStatus, ResponseActionStatus, ResponseActionType
from app.models.tables import Incident, ResponseAction, User
from app.services import incident_service as incident_svc

logger = logging.getLogger(__name__)


class ResponseError(RuntimeError):
    """A response action cannot be created or moved to the requested state."""


class FirewallError(ResponseError):
    """The firewall driver refused or failed to apply a change."""


class FirewallDriver(Protocol):
    name: str

    def block(self, ip: str, entry: dict[str, Any]) -> dict[str, Any]: ...

    def unblock(self, ip: str) -> dict[str, Any]: ...


class FileBlocklistDriver:
    """Maintains a JSON blocklist file that an enforcing gateway renders into rules.

    The write is atomic (temp file plus rename), so a gateway reading the file never sees
    a half-written list and drops its rules mid-incident.
    """

    name = "file"

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, Any]:
        try:
            with self.path.open(encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return {"version": 1, "updated_at": None, "blocked": {}}
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            # Refuse rather than overwrite: a corrupt file may still hold live blocks.
            raise FirewallError(f"blocklist {self.path} unreadable: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("blocked"), dict):
            raise FirewallError(f"blocklist {self.path} has an unexpected structure")
        return data

    def _save(self, data: dict[str, Any]) -> None:
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".blocked-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        except OSError as exc:
            Path(tmp).unlink(missing_ok=True)
            raise FirewallError(f"could not write blocklist {self.path}: {exc}") from exc

    def block(self, ip: str, entry: dict[str, Any]) -> dict[str, Any]:
        data = self._load()
        data["blocked"][ip] = entry
        self._save(data)
        return {"driver": self.name, "path": str(self.path), "blocked_count": len(data["blocked"])}

    def unblock(self, ip: str) -> dict[str, Any]:
        data = self._load()
        existed = data["blocked"].pop(ip, None) is not None
        self._save(data)
        return {
            "driver": self.name,
            "path": str(self.path),
            "blocked_count": len(data["blocked"]),
            "was_blocked": existed,
        }


class NullFirewallDriver:
    """Explicit no-op for environments with no enforcement point (tests, local runs).

    It raises instead of pretending: an executed block that changed nothing is worse than
    a failed one, because the console would show a contained incident that is not contained.
    """

    name = "none"

    def block(self, ip: str, entry: dict[str, Any]) -> dict[str, Any]:
        raise FirewallError(
            "No firewall driver configured: set SENTINELX_FIREWALL_DRIVER=file (or implement a driver)"
        )

    def unblock(self, ip: str) -> dict[str, Any]:
        raise FirewallError("No firewall driver configured")


def get_driver(settings: Settings | None = None) -> FirewallDriver:
    settings = settings or get_settings()
    name = (settings.firewall_driver or "none").strip().lower()
    if name == "file":
        return FileBlocklistDriver(settings.firewall_blocklist_path)
    if name in ("none", "null", ""):
        return NullFirewallDriver()
    raise FirewallError(f"Unknown firewall driver '{settings.firewall_driver}'")


# --------------------------------------------------------------------------- #
# Lifecycle
# --------------------------------------------------------------------------- #
def _validate_target(ip: str, settings: Settings) -> str:
    try:
        target = str(assert_in_lab_subnets(ip, settings.lab_allowed_cidrs))
    except LabTargetViolation as exc:
        raise ResponseError(str(exc)) from exc
    return target


def propose(
    db: Session,
    *,
    incident: Incident,
    ip: str,
    reason: str,
    actor: User,
    action_type: ResponseActionType = ResponseActionType.BLOCK_IP,
    settings: Settings | None = None,
) -> ResponseAction:
    settings = settings or get_settings()
    target = _validate_target(ip, settings)

    open_existing = db.execute(
        select(ResponseAction).where(
            ResponseAction.incident_id == incident.id,
            ResponseAction.target_ip == target,
            ResponseAction.action_type == action_type,
            ResponseAction.status.in_(
                [
                    ResponseActionStatus.PENDING_APPROVAL,
                    ResponseActionStatus.APPROVED,
                    ResponseActionStatus.EXECUTED,
                ]
            ),
        )
    ).scalars().first()
    if open_existing is not None:
        raise ResponseError(
            f"A {action_type.value} action for {target} is already {open_existing.status.value}"
        )

    action = ResponseAction(
        incident_id=incident.id,
        action_type=action_type,
        target_ip=target,
        status=ResponseActionStatus.PENDING_APPROVAL,
        requested_by=actor.id,
        reason=reason.strip(),
        execution_result={},
    )
    db.add(action)
    db.commit()
    incident_svc.record_audit(
        db,
        action="response.proposed",
        target_type="response_action",
        target_id=str(action.id),
        actor=actor,
        details={
            "incident_id": str(incident.id),
            "action_type": action_type.value,
            "target_ip": target,
            "reason": action.reason,
        },
    )
    return action


def reject(db: Session, action: ResponseAction, actor: User, note: str = "") -> ResponseAction:
    if action.status is not ResponseActionStatus.PENDING_APPROVAL:
        raise ResponseError(f"Cannot reject an action that is {action.status.value}")
    action.status = ResponseActionStatus.REJECTED
    action.approved_by = actor.id
    action.execution_result = {"rejected": True, "note": note}
    db.commit()
    incident_svc.record_audit(
        db,
        action="response.rejected",
        target_type="response_action",
        target_id=str(action.id),
        actor=actor,
        details={"target_ip": str(action.target_ip), "note": note},
    )
    return action


def approve_and_execute(
    db: Session,
    action: ResponseAction,
    actor: User,
    *,
    driver: FirewallDriver | None = None,
    settings: Settings | None = None,
) -> ResponseAction:
    settings = settings or get_settings()
    if action.status is not ResponseActionStatus.PENDING_APPROVAL:
        raise ResponseError(f"Cannot approve an action that is {action.status.value}")
    if action.requested_by is not None and action.requested_by == actor.id:
        raise ResponseError("A block must be approved by a different user than the one who requested it")

    target = _validate_target(str(action.target_ip), settings)
    action.status = ResponseActionStatus.APPROVED
    action.approved_by = actor.id
    db.commit()

    driver = driver or get_driver(settings)
    entry = {
        "incident_id": str(action.incident_id),
        "action_id": str(action.id),
        "reason": action.reason,
        "added_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        result = driver.block(target, entry) if action.action_type is ResponseActionType.BLOCK_IP else driver.unblock(target)
    except FirewallError as exc:
        action.status = ResponseActionStatus.FAILED
        action.execution_result = {"driver": getattr(driver, "name", "unknown"), "error": str(exc)}
        db.commit()
        incident_svc.record_audit(
            db,
            action="response.failed",
            target_type="response_action",
            target_id=str(action.id),
            actor=actor,
            details={"target_ip": target, "error": str(exc)},
        )
        return action

    action.status = ResponseActionStatus.EXECUTED
    action.execution_result = {**result, "executed_at": datetime.now(timezone.utc).isoformat()}
    db.commit()
    incident_svc.record_audit(
        db,
        action="response.executed",
        target_type="response_action",
        target_id=str(action.id),
        actor=actor,
        details={"target_ip": target, "action_type": action.action_type.value, **result},
    )

    if action.action_type is ResponseActionType.BLOCK_IP:
        incident = db.get(Incident, action.incident_id)
        if incident is not None:
            # The lifecycle only allows New -> Triaged -> ..., and an approved block is a
            # triage decision, so step through it rather than jumping the state machine.
            for target_status, why in (
                (IncidentStatus.TRIAGED, "triaged by an approved block"),
                (IncidentStatus.CONTAINED, f"blocked {target}"),
            ):
                if incident.status in (
                    IncidentStatus.CONTAINED,
                    IncidentStatus.RESOLVED,
                    IncidentStatus.FALSE_POSITIVE,
                ):
                    break
                if not incident_svc.can_transition(incident.status, target_status):
                    continue
                try:
                    incident_svc.transition_incident(db, incident, target_status, actor, reason=why)
                except incident_svc.TransitionError as exc:  # status moved meanwhile
                    logger.info("incident %s not auto-contained: %s", incident.id, exc)
                    break
    return action

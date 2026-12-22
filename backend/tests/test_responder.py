"""Response-action tests: the lab guard, the two-person approval, and the drivers.

These use a database stand-in because the interesting behaviour is the state machine and
the firewall write, both of which are pure functions of the rows involved. The SQL itself
is exercised by the API smoke run against Postgres.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest

from app.core.config import Settings
from app.models.base import IncidentStatus, ResponseActionStatus, ResponseActionType
from app.models.tables import Incident, ResponseAction, User
from app.services import responder


class _Rows:
    def __init__(self, rows):
        self._rows = list(rows)

    def scalars(self):
        return self

    def all(self):
        return list(self._rows)

    def first(self):
        return self._rows[0] if self._rows else None


class FakeSession:
    def __init__(self, rows=None, incident=None):
        self.rows = list(rows or [])
        self.incident = incident
        self.added = []
        self.commits = 0

    def execute(self, _stmt):
        return _Rows(self.rows)

    def add(self, obj):
        self.added.append(obj)
        self.rows.append(obj)

    def commit(self):
        self.commits += 1

    def get(self, model, _ident):
        return self.incident if model is Incident else None

    def refresh(self, _obj):
        return None


def _settings(tmp_path: Path, **overrides) -> Settings:
    values = {"firewall_driver": "file", "firewall_blocklist_path": tmp_path / "blocked.json"}
    values.update(overrides)
    return Settings(**values)


def _user(name: str, role: str = "analyst") -> User:
    return User(
        id=uuid.uuid4(),
        username=name,
        email=f"{name}@example.com",
        password_hash="x",
        role=role,
    )


def _incident(status: IncidentStatus = IncidentStatus.NEW) -> Incident:
    return Incident(id=uuid.uuid4(), title="Test incident", status=status, severity="high")


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "172.28.30.10", "127.0.0.1", "not-an-ip"])
def test_propose_refuses_targets_outside_the_lab(tmp_path, ip):
    db = FakeSession()
    with pytest.raises(responder.ResponseError):
        responder.propose(
            db,
            incident=_incident(),
            ip=ip,
            reason="containment",
            actor=_user("analyst"),
            settings=_settings(tmp_path),
        )
    assert not [row for row in db.added if isinstance(row, ResponseAction)]


def test_approve_revalidates_the_target(tmp_path):
    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=uuid.uuid4(),
        action_type=ResponseActionType.BLOCK_IP,
        target_ip="172.28.10.10",
        status=ResponseActionStatus.PENDING_APPROVAL,
        requested_by=uuid.uuid4(),
        reason="",
        execution_result={},
    )
    action.target_ip = "8.8.8.8"  # as if the row had been tampered with after approval
    with pytest.raises(responder.ResponseError):
        responder.approve_and_execute(
            FakeSession(), action, _user("admin", "admin"), settings=_settings(tmp_path)
        )


def test_propose_creates_a_pending_action(tmp_path):
    db = FakeSession()
    incident = _incident()
    action = responder.propose(
        db,
        incident=incident,
        ip="172.28.10.10",
        reason="scanner",
        actor=_user("analyst"),
        settings=_settings(tmp_path),
    )
    assert action.status is ResponseActionStatus.PENDING_APPROVAL
    assert str(action.target_ip) == "172.28.10.10"
    assert action.approved_by is None
    assert action in db.added


def test_duplicate_proposal_is_refused(tmp_path):
    incident = _incident()
    existing = ResponseAction(
        id=uuid.uuid4(),
        incident_id=incident.id,
        action_type=ResponseActionType.BLOCK_IP,
        target_ip="172.28.10.10",
        status=ResponseActionStatus.PENDING_APPROVAL,
        reason="",
        execution_result={},
    )
    db = FakeSession([existing])
    with pytest.raises(responder.ResponseError, match="already pending_approval"):
        responder.propose(
            db,
            incident=incident,
            ip="172.28.10.10",
            reason="again",
            actor=_user("analyst"),
            settings=_settings(tmp_path),
        )


def test_requester_cannot_approve_their_own_block(tmp_path):
    requester = _user("analyst")
    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=uuid.uuid4(),
        action_type=ResponseActionType.BLOCK_IP,
        target_ip="172.28.10.10",
        status=ResponseActionStatus.PENDING_APPROVAL,
        requested_by=requester.id,
        reason="",
        execution_result={},
    )
    with pytest.raises(responder.ResponseError, match="different user"):
        responder.approve_and_execute(FakeSession(), action, requester, settings=_settings(tmp_path))


def test_approved_block_is_written_and_the_incident_is_contained(tmp_path):
    incident = _incident()
    db = FakeSession(incident=incident)
    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=incident.id,
        action_type=ResponseActionType.BLOCK_IP,
        target_ip="172.28.10.10",
        status=ResponseActionStatus.PENDING_APPROVAL,
        requested_by=uuid.uuid4(),
        reason="c2 beacon",
        execution_result={},
    )
    settings = _settings(tmp_path)
    admin = _user("admin", "admin")
    result = responder.approve_and_execute(db, action, admin, settings=settings)

    assert result.status is ResponseActionStatus.EXECUTED
    assert result.approved_by == admin.id
    payload = json.loads(settings.firewall_blocklist_path.read_text())
    assert "172.28.10.10" in payload["blocked"]
    assert payload["blocked"]["172.28.10.10"]["incident_id"] == str(incident.id)
    assert incident.status is IncidentStatus.CONTAINED
    assert any(getattr(row, "action", None) == "response.executed" for row in db.added)


def test_a_failed_driver_marks_the_action_failed_and_leaves_the_incident_open(tmp_path):
    incident = _incident()
    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=incident.id,
        action_type=ResponseActionType.BLOCK_IP,
        target_ip="172.28.10.10",
        status=ResponseActionStatus.PENDING_APPROVAL,
        requested_by=uuid.uuid4(),
        reason="",
        execution_result={},
    )
    db = FakeSession(incident=incident)
    result = responder.approve_and_execute(
        db,
        action,
        _user("admin", "admin"),
        driver=responder.NullFirewallDriver(),
        settings=_settings(tmp_path),
    )
    assert result.status is ResponseActionStatus.FAILED
    assert "No firewall driver configured" in result.execution_result["error"]
    assert incident.status is IncidentStatus.NEW


def test_approving_twice_is_refused(tmp_path):
    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=uuid.uuid4(),
        action_type=ResponseActionType.BLOCK_IP,
        target_ip="172.28.10.10",
        status=ResponseActionStatus.EXECUTED,
        requested_by=uuid.uuid4(),
        reason="",
        execution_result={},
    )
    with pytest.raises(responder.ResponseError, match="Cannot approve"):
        responder.approve_and_execute(FakeSession(), action, _user("admin", "admin"), settings=_settings(tmp_path))


def test_reject_records_the_decider(tmp_path):
    action = ResponseAction(
        id=uuid.uuid4(),
        incident_id=uuid.uuid4(),
        action_type=ResponseActionType.BLOCK_IP,
        target_ip="172.28.10.10",
        status=ResponseActionStatus.PENDING_APPROVAL,
        requested_by=uuid.uuid4(),
        reason="",
        execution_result={},
    )
    admin = _user("admin", "admin")
    result = responder.reject(FakeSession(), action, admin, "known jump host")
    assert result.status is ResponseActionStatus.REJECTED
    assert result.approved_by == admin.id
    assert result.execution_result["note"] == "known jump host"


def test_blocklist_is_written_atomically_and_survives_reload(tmp_path):
    path = tmp_path / "nested" / "blocked.json"
    driver = responder.FileBlocklistDriver(path)
    driver.block("172.28.10.10", {"reason": "a"})
    driver.block("172.28.10.20", {"reason": "b"})
    payload = json.loads(path.read_text())
    assert set(payload["blocked"]) == {"172.28.10.10", "172.28.10.20"}
    assert payload["version"] == 1
    assert payload["updated_at"]
    assert not list(path.parent.glob(".blocked-*")), "the temp file should have been renamed, not left behind"


def test_unblock_removes_the_entry_and_reports_whether_it_was_there(tmp_path):
    path = tmp_path / "blocked.json"
    driver = responder.FileBlocklistDriver(path)
    driver.block("172.28.10.10", {})
    assert driver.unblock("172.28.10.10")["was_blocked"] is True
    assert driver.unblock("172.28.10.10")["was_blocked"] is False
    assert json.loads(path.read_text())["blocked"] == {}


def test_corrupt_blocklist_is_refused_rather_than_overwritten(tmp_path):
    path = tmp_path / "blocked.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(responder.FirewallError, match="unreadable"):
        responder.FileBlocklistDriver(path).block("172.28.10.10", {})
    assert path.read_text() == "{not json"


def test_get_driver_rejects_an_unknown_name(tmp_path):
    with pytest.raises(responder.FirewallError, match="Unknown firewall driver"):
        responder.get_driver(_settings(tmp_path, firewall_driver="telepathy"))

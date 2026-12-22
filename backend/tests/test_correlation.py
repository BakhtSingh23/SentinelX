"""Tests for the correlation rule, the risk formula and the incident lifecycle.

Pure functions only. The database-backed assembly (timeline, graph, attach) is
exercised by the running stack, not here.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.models.base import IncidentStatus
from app.services.correlation import (
    RISK_FORMULA_VERSION,
    RISK_WEIGHTS,
    STAGE_ORDER,
    AlertView,
    IncidentView,
    RiskInputs,
    choose_incident,
    compute_risk,
    incident_title,
    order_stages,
    primary_pair,
    stage_rank,
)
from app.services.incident_service import ALLOWED_TRANSITIONS, TransitionError, can_transition

NOW = datetime(2026, 12, 23, 0, 30, tzinfo=timezone.utc)


def _alert(
    src: str | None = "172.28.10.10",
    dst: str | None = "172.28.20.10",
    stage: str = "recon",
    first: datetime = NOW,
    last: datetime | None = None,
) -> AlertView:
    return AlertView(
        alert_id=uuid.uuid4(),
        src_ip=src,
        dst_ip=dst,
        dst_port=22,
        severity="high",
        confidence=0.85,
        attack_stage=stage,
        mitre_technique="T1046",
        first_seen=first,
        last_seen=last or first,
    )


def _incident(
    hosts: set[str],
    first: datetime = NOW,
    last: datetime = NOW,
    status: str = "new",
) -> IncidentView:
    return IncidentView(
        incident_id=uuid.uuid4(),
        hosts=frozenset(hosts),
        first_seen=first,
        last_seen=last,
        status=status,
    )


# --------------------------------------------------------------------------- #
# Risk formula
# --------------------------------------------------------------------------- #
def test_risk_matches_the_documented_arithmetic() -> None:
    """critical severity, 0.9 confidence, criticality 5, no intel, 4 of 5 stages."""
    result = compute_risk(
        RiskInputs(
            max_severity="critical",
            max_confidence=0.9,
            asset_criticality=5,
            threat_intel_score=0.0,
            stages=("recon", "access", "c2", "exfil"),
        )
    )
    # 100*0.35 + 90*0.15 + 100*0.15 + 0*0.15 + 80*0.20 = 79.5
    assert result.total == 79.5
    assert result.breakdown["formula_version"] == RISK_FORMULA_VERSION
    components = result.breakdown["components"]
    assert components["severity"]["contribution"] == 35.0
    assert components["confidence"]["contribution"] == 13.5
    assert components["asset_criticality"]["contribution"] == 15.0
    assert components["threat_intel"]["contribution"] == 0.0
    assert components["progression"]["contribution"] == 16.0


def test_risk_components_sum_to_the_total() -> None:
    result = compute_risk(
        RiskInputs("high", 0.7, 3, 42.0, ("recon", "access", "c2"))
    )
    contributions = sum(c["contribution"] for c in result.breakdown["components"].values())
    assert round(contributions, 1) == result.total


def test_risk_weights_are_normalised() -> None:
    assert pytest.approx(sum(RISK_WEIGHTS.values())) == 1.0


def test_more_attack_progression_scores_higher() -> None:
    def score(stages: tuple[str, ...]) -> float:
        return compute_risk(RiskInputs("high", 0.8, 3, 0.0, stages)).total

    assert score(("recon",)) < score(("recon", "access")) < score(tuple(STAGE_ORDER))


def test_higher_severity_scores_higher() -> None:
    def score(sev: str) -> float:
        return compute_risk(RiskInputs(sev, 0.8, 3, 0.0, ("recon",))).total

    assert score("low") < score("medium") < score("high") < score("critical")


def test_threat_intel_is_clamped_to_its_range() -> None:
    over = compute_risk(RiskInputs("high", 0.8, 3, 500.0, ("recon",)))
    at_max = compute_risk(RiskInputs("high", 0.8, 3, 100.0, ("recon",)))
    assert over.total == at_max.total
    assert over.breakdown["components"]["threat_intel"]["raw"] == 100.0


def test_risk_stays_inside_zero_to_one_hundred() -> None:
    lowest = compute_risk(RiskInputs("low", 0.0, 1, 0.0, ()))
    highest = compute_risk(RiskInputs("critical", 1.0, 5, 100.0, STAGE_ORDER))
    assert lowest.total >= 0.0
    assert highest.total <= 100.0
    assert highest.total == 100.0


def test_unknown_severity_falls_back_to_medium() -> None:
    unknown = compute_risk(RiskInputs("catastrophic", 0.5, 3, 0.0, ("recon",)))
    medium = compute_risk(RiskInputs("medium", 0.5, 3, 0.0, ("recon",)))
    assert unknown.total == medium.total


# --------------------------------------------------------------------------- #
# Stages
# --------------------------------------------------------------------------- #
def test_stage_ordering_follows_the_kill_chain() -> None:
    assert order_stages({"exfil", "recon", "c2", "access"}) == ["recon", "access", "c2", "exfil"]
    assert stage_rank("recon") < stage_rank("exfil")
    assert stage_rank("anomaly") > stage_rank("exfil")


# --------------------------------------------------------------------------- #
# Grouping
# --------------------------------------------------------------------------- #
def test_alert_without_hosts_never_groups() -> None:
    alert = _alert(src=None, dst=None)
    assert choose_incident(alert, [_incident({"172.28.20.10"})]) is None


def test_alert_joins_an_incident_sharing_a_host_inside_the_window() -> None:
    incident = _incident({"172.28.10.10", "172.28.20.10"}, first=NOW - timedelta(minutes=2), last=NOW)
    alert = _alert(first=NOW + timedelta(minutes=1))
    assert choose_incident(alert, [incident], window_seconds=900) == incident.incident_id


def test_alert_outside_the_window_starts_a_new_incident() -> None:
    incident = _incident({"172.28.10.10", "172.28.20.10"}, first=NOW - timedelta(hours=2), last=NOW - timedelta(hours=1))
    alert = _alert(first=NOW)
    assert choose_incident(alert, [incident], window_seconds=900) is None


def test_alert_before_the_window_starts_a_new_incident() -> None:
    incident = _incident({"172.28.10.10"}, first=NOW, last=NOW)
    alert = _alert(first=NOW - timedelta(hours=3))
    assert choose_incident(alert, [incident], window_seconds=900) is None


def test_closed_incidents_never_absorb_new_alerts() -> None:
    for closed in ("resolved", "false_positive"):
        incident = _incident({"172.28.10.10", "172.28.20.10"}, first=NOW, last=NOW, status=closed)
        assert choose_incident(_alert(), [incident]) is None


def test_stronger_host_overlap_wins() -> None:
    weak = _incident({"172.28.10.10"}, first=NOW, last=NOW)
    strong = _incident({"172.28.10.10", "172.28.20.10"}, first=NOW, last=NOW)
    assert choose_incident(_alert(), [weak, strong]) == strong.incident_id


def test_most_recently_active_incident_breaks_a_tie() -> None:
    hosts = {"172.28.10.10", "172.28.20.10"}
    older = _incident(hosts, first=NOW - timedelta(minutes=10), last=NOW - timedelta(minutes=5))
    newer = _incident(hosts, first=NOW - timedelta(minutes=4), last=NOW - timedelta(minutes=1))
    assert choose_incident(_alert(), [older, newer]) == newer.incident_id


def test_a_different_source_against_the_same_victim_starts_a_new_incident() -> None:
    """Sharing the victim is not enough: two actors hitting one host are two cases."""
    incident = _incident({"172.28.10.10", "172.28.20.10"}, first=NOW, last=NOW)
    other_actor = _alert(src="172.28.10.20")
    assert choose_incident(other_actor, [incident]) is None


def test_sourceless_alert_falls_back_to_host_overlap() -> None:
    """A SYN flood with spoofed origins is reported without a source address."""
    incident = _incident({"172.28.20.10"}, first=NOW, last=NOW)
    spoofed = _alert(src=None, dst="172.28.20.10", stage="dos")
    assert choose_incident(spoofed, [incident]) == incident.incident_id


def test_unrelated_hosts_never_group() -> None:
    incident = _incident({"10.9.9.9"})
    assert choose_incident(_alert(), [incident]) is None


# --------------------------------------------------------------------------- #
# Representative pair and title
# --------------------------------------------------------------------------- #
def test_primary_pair_picks_the_most_attacked_destination() -> None:
    views = [
        _alert(dst="172.28.20.10"),
        _alert(dst="172.28.20.10"),
        _alert(dst="172.28.20.11"),
    ]
    src, dst = primary_pair(views)
    assert dst == "172.28.20.10"
    assert src == "172.28.10.10"


def test_title_describes_the_observed_chain() -> None:
    single = incident_title(_alert(stage="recon"), ["recon"])
    assert "Reconnaissance" in single
    multi = incident_title(_alert(), ["recon", "access", "c2"])
    assert "Multi-stage" in multi


# --------------------------------------------------------------------------- #
# Lifecycle
# --------------------------------------------------------------------------- #
def test_documented_happy_path_is_allowed() -> None:
    path = [
        (IncidentStatus.NEW, IncidentStatus.TRIAGED),
        (IncidentStatus.TRIAGED, IncidentStatus.INVESTIGATING),
        (IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED),
        (IncidentStatus.CONTAINED, IncidentStatus.RESOLVED),
    ]
    for current, target in path:
        assert can_transition(current, target), f"{current} -> {target} should be allowed"


def test_false_positive_is_reachable_from_open_states() -> None:
    for current in (IncidentStatus.NEW, IncidentStatus.TRIAGED, IncidentStatus.INVESTIGATING):
        assert can_transition(current, IncidentStatus.FALSE_POSITIVE)


def test_skipping_stages_is_refused() -> None:
    assert not can_transition(IncidentStatus.NEW, IncidentStatus.RESOLVED)
    assert not can_transition(IncidentStatus.NEW, IncidentStatus.INVESTIGATING)
    assert not can_transition(IncidentStatus.NEW, IncidentStatus.CONTAINED)


def test_closed_incidents_are_terminal() -> None:
    for closed in (IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE):
        assert ALLOWED_TRANSITIONS[closed.value] == set()
        for target in IncidentStatus:
            assert not can_transition(closed, target)


def test_contained_can_go_back_to_investigating() -> None:
    assert can_transition(IncidentStatus.CONTAINED, IncidentStatus.INVESTIGATING)


def test_transition_error_is_a_value_error() -> None:
    assert issubclass(TransitionError, ValueError)

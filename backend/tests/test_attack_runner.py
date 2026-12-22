"""Safety and contract tests for the lab attack runner.

These run without Docker, Scapy or a victim: they cover the guard that keeps the
simulator inside the lab subnets and the CLI contract the demo depends on. The
staged attack itself is exercised by `make demo` in the lab.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNNER_PATH = REPO_ROOT / "lab" / "attacker" / "runner.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("sentinelx_attack_runner", RUNNER_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolve annotations through sys.modules, so register first.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


runner = _load_runner()


def test_guard_accepts_lab_targets() -> None:
    assert runner._guard("172.28.20.10") == "172.28.20.10"
    assert runner._guard("172.28.10.10") == "172.28.10.10"


@pytest.mark.parametrize(
    "target",
    [
        "8.8.8.8",          # public
        "1.1.1.1",          # public
        "192.168.1.10",     # private, not the lab
        "10.0.0.5",         # private, not the lab
        "127.0.0.1",        # loopback
        "172.29.20.10",     # adjacent /16, not the lab
        "example.com",      # hostname, not resolvable to the lab
        "",                 # empty
    ],
)
def test_guard_refuses_everything_outside_the_lab(target: str) -> None:
    with pytest.raises(SystemExit) as exc:
        runner._guard(target)
    assert exc.value.code == 2


def test_runner_refuses_an_out_of_lab_victim_before_any_traffic(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        runner.main(["--victim", "8.8.8.8", "--stage", "scan"])
    assert exc.value.code == 2

    records = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    refused = [r for r in records if r["action"] == "refused"]
    assert refused, "the refusal must be logged"
    assert refused[0]["stage"] == "guard"
    assert refused[0]["target"] == "8.8.8.8"
    # Nothing beyond the guard may run: no stage ever starts.
    assert not [r for r in records if r["stage"] in {"scan", "brute", "login", "beacon", "exfil"}]


def test_idle_mode_arms_the_guard_and_does_not_attack(capsys: pytest.CaptureFixture[str]) -> None:
    assert runner.main(["--idle", "--victim", "172.28.20.10"]) == 0
    records = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    actions = [r["action"] for r in records]
    assert "target_verified" in actions
    assert "idle" in actions
    assert "demo" not in actions


def test_unknown_stage_is_rejected() -> None:
    with pytest.raises(SystemExit) as exc:
        runner.main(["--stage", "ransomware"])
    assert exc.value.code == 2


def test_stage_list_matches_the_documented_chain() -> None:
    assert runner.STAGES == ("scan", "brute", "login", "beacon", "exfil")


def test_demo_config_defaults_keep_beaconing_inside_the_rule_window() -> None:
    """rule_c2_beaconing needs >=6 connections, mean interval 1.5-60s, CV <= 0.18."""
    cfg = runner.DemoConfig()
    assert cfg.beacon_count >= 6
    assert 1.5 <= cfg.beacon_interval <= 60.0
    # Total beacon span must fit the rule's 180s window.
    assert cfg.beacon_count * cfg.beacon_interval <= 180
    # Exfiltration must clear rule_unusual_outbound_volume's 512 KiB threshold.
    assert cfg.exfil_chunks * cfg.exfil_chunk_bytes >= 524_288

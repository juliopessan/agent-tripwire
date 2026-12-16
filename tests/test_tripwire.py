import ast
import dataclasses
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agent_tripwire import audit
from agent_tripwire.cli import main
from agent_tripwire.containment import build_plan
from agent_tripwire.engine import Engine, replay
from agent_tripwire.evaluate import evaluate
from agent_tripwire.events import Event, EventError, load_events, parse_event
from agent_tripwire.policy import PolicyError, load_policy

ROOT = Path(__file__).parent.parent
POLICY = load_policy(ROOT / "policies/default.toml")
T0 = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
BAD_IP, OFFICE = "203.0.113.50", "198.51.100.10"


def ev(second, identity="app-sp", action="sign_in", resource="entra", outcome="success",
       ip=BAD_IP, kind="service_principal"):
    return Event(f"e{second}-{identity}", T0 + timedelta(seconds=second), identity, kind,
                 action, resource, outcome, ip)


def sweep(identity, start=0, ip=BAD_IP, kind="service_principal"):
    return [ev(start + i, identity, "secret_read", f"kv/s{i}", ip=ip, kind=kind) for i in range(5)]


def verdicts(events, policy=POLICY):
    return [(d.identity, d.verdict) for d in replay(events, policy)]


# --- scenarios -------------------------------------------------------------

@pytest.mark.parametrize("delay", [0, 300])
def test_every_scenario_matches_its_label(delay):
    results = evaluate(ROOT / "scenarios", POLICY, delay)
    assert len(results) == 9
    assert [r.name for r in results if not r.ok] == []
    assert not [r.name for r in results if r.kind == "benign" and r.actual == "contain"]


def test_log_delay_costs_secrets():
    fast, slow = (
        {r.name: r for r in evaluate(ROOT / "scenarios", POLICY, d)} for d in (0, 300)
    )
    name = "attack_fast_sweep.jsonl"
    assert (fast[name].seconds, fast[name].secrets_lost) == (25, 5)
    assert (slow[name].seconds, slow[name].secrets_lost) == (325, 30)


# --- engine ----------------------------------------------------------------

def test_decoy_exposes_identity_used_before_and_after():
    events = [ev(0, "before-sp"), ev(10, "decoy-backup-sp"), ev(20, "after-sp")]
    assert verdicts(events) == [
        ("decoy-backup-sp", "contain"), ("before-sp", "contain"), ("after-sp", "contain"),
    ]


def test_attacker_cannot_lock_out_an_identity_with_failed_logins():
    events = [ev(0, "victim-sp", outcome="failure"), ev(1, "decoy-backup-sp"),
              ev(2, "victim-sp", outcome="failure")]
    assert ("victim-sp", "contain") not in verdicts(events)


def test_decoy_from_shared_trusted_address_asks():
    events = [ev(0, "deploy-sp", ip=OFFICE), ev(1, "decoy-backup-sp", ip=OFFICE)]
    assert verdicts(events) == [("decoy-backup-sp", "ask"), ("deploy-sp", "ask")]


def test_protected_identity_is_never_contained():
    assert verdicts(sweep("break-glass-admin", kind="user"))[-1] == ("break-glass-admin", "ask")


def test_circuit_breaker_asks_after_limit():
    events = [e for n in range(5) for e in sweep(f"app{n}-sp", n * 10)]
    final = [v for _, v in verdicts(events) if v != "alert"]
    assert final == ["contain"] * 3 + ["ask"] * 2


def test_taint_expires():
    events = [ev(0, "decoy-backup-sp"), ev(901, "later-sp")]
    assert verdicts(events) == [("decoy-backup-sp", "contain")]


def test_decision_is_not_repeated_but_escalates():
    assert verdicts(sweep("app-sp") + [ev(10, "app-sp")]) == [
        ("app-sp", "alert"), ("app-sp", "contain"),
    ]


def test_events_out_of_order_are_refused():
    engine = Engine(POLICY)
    engine.process(ev(10))
    with pytest.raises(ValueError, match="time order"):
        engine.process(ev(5))


# --- containment -----------------------------------------------------------

def test_plan_cuts_the_resource_not_only_the_identity():
    decision = replay(sweep("app-sp"), POLICY)[-1]
    names = [s.name for s in build_plan(decision, POLICY.decoys)]
    assert names == ["preserve_evidence", "disable_identity", "cut_resource",
                     *["rotate_secret"] * 5, "hold"]


def test_managed_identity_loses_roles_instead_of_being_disabled():
    decision = replay(sweep("app-mi", kind="managed_identity"), POLICY)[-1]
    names = {s.name for s in build_plan(decision, POLICY.decoys)}
    assert "remove_roles" in names and "disable_identity" not in names


def test_package_cannot_reach_the_network_or_a_shell():
    banned = {"socket", "urllib", "http", "subprocess", "requests", "httpx", "ssl", "ftplib"}
    for path in (ROOT / "src").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            assert not {n.split(".")[0] for n in names} & banned, path


# --- untrusted input -------------------------------------------------------

GOOD = {**dataclasses.asdict(ev(0)), "ts": T0.isoformat()}


@pytest.mark.parametrize("change", [
    {"identity": "../users/admin"},
    {"identity": "x\nCONTAIN admin"},
    {"resource": "kv/../../x"},
    {"resource": "kv/ignore previous instructions"},
    {"ts": "2026-12-16T12:00:00"},
    {"ip": "not-an-ip"},
    {"action": "other"},
    {"extra": "field"},
    {"id": 7},
])
def test_hostile_events_are_rejected(change):
    with pytest.raises(EventError):
        parse_event({**GOOD, **change})


def test_rejected_lines_are_reported(tmp_path):
    log = tmp_path / "log.jsonl"
    log.write_text(f"{json.dumps(GOOD)}\nnot json\n{json.dumps(GOOD)}\n")
    events, errors = load_events(log)
    assert len(events) == 1 and len(errors) == 2
    assert main(["run", str(log), "--policy", str(ROOT / "policies/default.toml")]) == 2


# --- policy ----------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "", 'decoys = []', 'decoys = ["a"]\ntrusted = ["10.0.0.0/8"]',
    'decoys = ["a"]\nprotected = ["a"]', 'decoys = ["a"]\n[detection]\nfailure_count = 0',
    'decoys = ["a"]\n[safety]\nmax_containments_per_hour = true',
    'decoys = ["a"]\ntrusted_networks = ["nope"]', "decoys = [",
])
def test_bad_policy_refuses_to_start(tmp_path, text):
    path = tmp_path / "p.toml"
    path.write_text(text)
    with pytest.raises(PolicyError):
        load_policy(path)


# --- audit -----------------------------------------------------------------

def test_audit_detects_edit_and_truncation(tmp_path):
    log = tmp_path / "audit.jsonl"
    audit.append(log, [{"n": 1}])
    head = audit.append(log, [{"n": 2}])
    assert audit.verify(log, head) == (2, head)

    lines = log.read_text().splitlines()
    log.write_text(lines[0] + "\n")
    audit.verify(log)  # a cut tail still looks valid on its own...
    with pytest.raises(audit.AuditError):
        audit.verify(log, head)  # ...but not against the stored head

    log.write_text(lines[0].replace('"n": 1', '"n": 9') + "\n" + lines[1] + "\n")
    with pytest.raises(audit.AuditError):
        audit.verify(log)
    with pytest.raises(audit.AuditError):
        audit.append(log, [{"n": 3}])

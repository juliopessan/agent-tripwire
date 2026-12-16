"""Regenerate the synthetic scenarios: python scenarios/generate.py

All identities are fictional and all addresses come from documentation ranges.
"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).parent
START = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
ATTACKER, RUNNER, OFFICE = "203.0.113.50", "192.0.2.20", "198.51.100.10"
SP, USER = "service_principal", "user"
manifest = []


def scenario(name, kind, identity, expected, note, rows):
    lines = []
    for n, (second, who, who_kind, action, resource, outcome, ip) in enumerate(rows, 1):
        ts = (START + timedelta(seconds=second)).isoformat()
        event = dict(id=f"{name}-{n:03}", ts=ts, identity=who, identity_kind=who_kind,
                     action=action, resource=resource, outcome=outcome, ip=ip)
        lines.append(json.dumps(event))
    (HERE / f"{name}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest.append(dict(file=f"{name}.jsonl", kind=kind, identity=identity,
                         expected=expected, note=note))


def login(second, who, ip, outcome="success", kind=SP):
    return (second, who, kind, "sign_in", "entra", outcome, ip)


def reads(start, step, count, who, ip, kind=SP):
    return [(start + i * step, who, kind, "secret_read", f"kv-prod/secret-{i + 1:02}",
             "success", ip) for i in range(count)]


scenario("attack_decoy_first", "attack", "billing-sp", "contain",
         "Attacker tries the decoy, then a real stolen credential.",
         [login(0, "decoy-backup-sp", ATTACKER), login(20, "billing-sp", ATTACKER),
          *reads(25, 10, 20, "billing-sp", ATTACKER)])
scenario("attack_decoy_second", "attack", "billing-sp", "contain",
         "The real credential is used first; the decoy exposes it afterwards.",
         [login(0, "billing-sp", ATTACKER), *reads(10, 15, 3, "billing-sp", ATTACKER),
          login(45, "decoy-backup-sp", ATTACKER), *reads(55, 10, 20, "billing-sp", ATTACKER)])
scenario("attack_fast_sweep", "attack", "reports-sp", "contain",
         "No decoy touched: many secrets read quickly from an unknown network.",
         [login(0, "reports-sp", ATTACKER), *reads(5, 5, 30, "reports-sp", ATTACKER)])
scenario("attack_protected_identity", "attack", "break-glass-admin", "ask",
         "Emergency account: never contained without a human.",
         [login(0, "break-glass-admin", ATTACKER, kind=USER),
          *reads(5, 5, 8, "break-glass-admin", ATTACKER, USER)])
scenario("attack_low_and_slow", "attack", "crm-sp", "alert",
         "KNOWN GAP: one secret every 10 minutes, no decoy. Alerts but is not stopped.",
         [login(0, "crm-sp", ATTACKER), *reads(60, 600, 6, "crm-sp", ATTACKER)])
scenario("benign_nightly_rotation", "benign", "rotation-sp", "alert",
         "Rotation job reads many secrets from a trusted network.",
         [login(0, "rotation-sp", "10.0.4.8"), *reads(2, 2, 15, "rotation-sp", "10.0.4.8")])
scenario("benign_new_runner", "benign", "deploy-sp", "alert",
         "Deploy from a new build runner reads three secrets.",
         [login(0, "deploy-sp", RUNNER), *reads(3, 2, 3, "deploy-sp", RUNNER)])
scenario("benign_broken_deploy", "benign", "deploy-sp", "alert",
         "Expired secret makes the pipeline retry in a loop.",
         [login(i * 4, "deploy-sp", "10.0.4.9", "failure") for i in range(10)])
scenario("benign_internal_scanner", "benign", "deploy-sp", "ask",
         "Your own scanner tests the decoy from the shared office address.",
         [login(0, "deploy-sp", OFFICE), login(30, "decoy-backup-sp", OFFICE),
          login(60, "deploy-sp", OFFICE)])

(HERE / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

"""Replay logs, score scenarios and verify audit trails. Simulation only."""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from . import audit
from .containment import build_plan
from .engine import replay
from .evaluate import evaluate
from .events import load_events
from .policy import PolicyError, load_policy


def _run(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    events, errors = load_events(args.events)
    for error in errors:
        print(f"REJECTED {error}", file=sys.stderr)
    records = []
    for d in replay(events, policy, timedelta(seconds=args.delay)):
        plan = build_plan(d, policy.decoys)
        print(f"\n{d.verdict.upper():8} {d.identity} from {d.ip} at {d.decided_at.isoformat()}")
        print(f"  why: {d.reason} [{', '.join(d.signals)}]")
        for number, step in enumerate(plan, 1):
            print(f"  {number}. [simulated] {step.name}: {step.detail}")
        records.append(
            {
                "verdict": d.verdict,
                "identity": d.identity,
                "ip": d.ip,
                "reason": d.reason,
                "signals": list(d.signals),
                "event_id": d.event_id,
                "decided_at": d.decided_at.isoformat(),
                "plan": [[s.name, s.detail] for s in plan],
                "mode": "simulation",
            }
        )
    print(f"\n{len(events)} events, {len(errors)} rejected, {len(records)} decisions")
    if args.audit:
        print(f"audit head: {audit.append(args.audit, records)}")
    return 2 if errors else 0


def _evaluate(args: argparse.Namespace) -> int:
    results = evaluate(args.scenarios, load_policy(args.policy), args.delay)
    print(f"log delay: {args.delay}s")
    print(f"{'scenario':34}{'expected':10}{'actual':10}{'seconds':>8}{'secrets':>9}")
    for r in results:
        seconds = "-" if r.seconds is None else f"{r.seconds:.0f}"
        lost = "-" if r.secrets_lost is None else r.secrets_lost
        flag = "" if r.ok else "  MISMATCH"
        print(f"{r.name:34}{r.expected:10}{r.actual:10}{seconds:>8}{lost:>9}{flag}")
    attacks = [r for r in results if r.kind == "attack"]
    benign = [r for r in results if r.kind == "benign"]
    print(f"\nattacks contained:  {sum(r.actual == 'contain' for r in attacks)}/{len(attacks)}")
    print(f"sent to a human:    {sum(r.actual == 'ask' for r in attacks)}/{len(attacks)}")
    print(f"attacks not stopped:{sum(r.actual in ('alert', 'none') for r in attacks):2}"
          f"/{len(attacks)}")
    print(f"benign contained:   {sum(r.actual == 'contain' for r in benign)}/{len(benign)}")
    return 0 if all(r.ok for r in results) else 1


def _verify(args: argparse.Namespace) -> int:
    count, head = audit.verify(args.log, args.head)
    print(f"OK: {count} records, head {head}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tripwire", description=__doc__)
    commands = parser.add_subparsers(required=True)

    run = commands.add_parser("run", help="replay a JSONL log and print simulated plans")
    run.add_argument("events", type=Path)
    run.add_argument("--audit", type=Path, help="append decisions to this hash-chained log")
    run.set_defaults(func=_run)

    score = commands.add_parser("evaluate", help="score the engine on labelled scenarios")
    score.add_argument("--scenarios", type=Path, default=Path("scenarios"))
    score.set_defaults(func=_evaluate)

    for command in (run, score):
        command.add_argument("--policy", type=Path, default=Path("policies/default.toml"))
        command.add_argument("--delay", type=int, default=0, help="log latency in seconds")

    check = commands.add_parser("verify", help="verify an audit log")
    check.add_argument("log", type=Path)
    check.add_argument("--head", help="head hash you stored elsewhere")
    check.set_defaults(func=_verify)

    args = parser.parse_args(argv)
    if getattr(args, "delay", 0) < 0:
        parser.error("--delay must be zero or more")
    try:
        return args.func(args)
    except (PolicyError, audit.AuditError, OSError, ValueError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

"""Deterministic decision engine. No LLM and no I/O: same events, same verdicts."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from .events import Event
from .policy import Policy

ALERT, ASK, CONTAIN = "alert", "ask", "contain"
_RANK = {ALERT: 1, ASK: 2, CONTAIN: 3}


@dataclass(frozen=True)
class Decision:
    verdict: str
    identity: str
    identity_kind: str
    ip: str
    signals: tuple[str, ...]
    reason: str
    event_id: str
    event_ts: datetime
    decided_at: datetime
    resources: tuple[str, ...]


class Engine:
    """Feed events in time order. `ingest_delay` models log latency in replays."""

    def __init__(self, policy: Policy, ingest_delay: timedelta = timedelta(0)):
        self.policy = policy
        self.delay = ingest_delay
        self.history: list[Event] = []
        self.signals: dict[str, dict[str, datetime]] = {}
        self.tainted: dict[str, datetime] = {}
        self.issued: dict[str, tuple[int, datetime]] = {}
        self.containments: list[datetime] = []

    def process(self, event: Event) -> list[Decision]:
        if self.history and event.ts < self.history[-1].ts:
            raise ValueError("events must be in time order")
        cutoff = event.ts - self.policy.correlation
        self.history = [e for e in self.history if e.ts >= cutoff]
        self.history.append(event)

        if event.identity in self.policy.decoys:
            return self._decoy_hit(event)

        self._detect(event)
        active = {n for n, ts in self.signals.get(event.identity, {}).items() if ts >= cutoff}
        taint = self.tainted.get(event.ip)
        if taint is not None and taint >= cutoff:
            return self._pivot(event, active)
        if {"secret_sweep", "untrusted_secret_access"} <= active:
            return self._decide(
                CONTAIN, event, active, "many secrets read quickly from an untrusted network"
            )
        if active:
            return self._decide(ALERT, event, active, "suspicious, but not enough to contain")
        return []

    def _detect(self, event: Event) -> None:
        policy, mine = self.policy, [e for e in self.history if e.identity == event.identity]
        found = self.signals.setdefault(event.identity, {})
        if event.action == "secret_read" and event.outcome == "success":
            if not policy.is_trusted(event.ip):
                found["untrusted_secret_access"] = event.ts
            start = event.ts - timedelta(seconds=policy.sweep_window_seconds)
            secrets = {
                e.resource
                for e in mine
                if e.action == "secret_read" and e.outcome == "success" and e.ts >= start
            }
            if len(secrets) >= policy.sweep_distinct_secrets:
                found["secret_sweep"] = event.ts
        if event.outcome == "failure":
            start = event.ts - timedelta(seconds=policy.failure_window_seconds)
            failures = sum(e.outcome == "failure" and e.ts >= start for e in mine)
            if failures >= policy.failure_count:
                found["failure_burst"] = event.ts

    def _decoy_hit(self, event: Event) -> list[Decision]:
        """A decoy has no legitimate use. Contain its source, then whoever shared it."""
        self.tainted[event.ip] = event.ts
        trusted = self.policy.is_trusted(event.ip)
        reason = "decoy used from a trusted network" if trusted else "decoy credential used"
        decisions = self._decide(ASK if trusted else CONTAIN, event, {"decoy_use"}, reason)
        companions = {}
        for past in self.history:
            # A failed sign-in proves nothing about whether the credential is stolen.
            if (
                past.ip == event.ip
                and past.outcome == "success"
                and past.identity not in self.policy.decoys
            ):
                companions[past.identity] = past
        for past in companions.values():
            decisions += self._pivot(past, set(), trigger=event)
        return decisions

    def _pivot(
        self, event: Event, active: set[str], trigger: Event | None = None
    ) -> list[Decision]:
        if event.outcome != "success":
            reason = "failed call from a decoy source"
            return self._decide(ALERT, event, active | {"decoy_source"}, reason)
        verdict = ASK if self.policy.is_trusted(event.ip) else CONTAIN
        reason = "identity used from the same source as a decoy"
        return self._decide(verdict, event, active | {"decoy_source"}, reason, trigger)

    def _decide(
        self,
        verdict: str,
        event: Event,
        signals: set[str],
        reason: str,
        trigger: Event | None = None,
    ) -> list[Decision]:
        trigger = trigger or event
        if verdict == CONTAIN and event.identity in self.policy.protected:
            verdict, reason = ASK, f"{reason}; protected identity"
        # One decision per identity and level, unless the situation gets worse.
        previous = self.issued.get(event.identity)
        if previous and previous[1] >= trigger.ts - self.policy.correlation:
            if _RANK[verdict] <= previous[0]:
                return []
        if verdict == CONTAIN:
            hour_ago = trigger.ts - timedelta(hours=1)
            self.containments = [t for t in self.containments if t > hour_ago]
            if len(self.containments) >= self.policy.max_containments_per_hour:
                verdict, reason = ASK, f"{reason}; circuit breaker open"
                if previous and _RANK[ASK] <= previous[0]:
                    return []
            else:
                self.containments.append(trigger.ts)
        self.issued[event.identity] = (_RANK[verdict], trigger.ts)
        resources = {
            e.resource
            for e in self.history
            if e.identity == event.identity
            and e.action == "secret_read"
            and e.outcome == "success"
        }
        return [
            Decision(
                verdict=verdict,
                identity=event.identity,
                identity_kind=event.identity_kind,
                ip=event.ip,
                signals=tuple(sorted(signals)),
                reason=reason,
                event_id=trigger.id,
                event_ts=trigger.ts,
                decided_at=trigger.ts + self.delay,
                resources=tuple(sorted(resources)),
            )
        ]


def replay(events: list[Event], policy: Policy, delay: timedelta = timedelta(0)) -> list[Decision]:
    engine = Engine(policy, delay)
    return [decision for event in events for decision in engine.process(event)]

"""Score the engine against labelled scenarios, including the one it should miss."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from .engine import ASK, CONTAIN, replay
from .events import load_events
from .policy import Policy


@dataclass(frozen=True)
class Result:
    name: str
    kind: str
    expected: str
    actual: str
    seconds: float | None
    secrets_lost: int | None

    @property
    def ok(self) -> bool:
        return self.expected == self.actual


def evaluate(folder: Path, policy: Policy, delay_seconds: int = 0) -> list[Result]:
    results = []
    for case in json.loads((folder / "manifest.json").read_text(encoding="utf-8")):
        events, errors = load_events(folder / case["file"])
        if errors:
            raise ValueError(f"{case['file']}: {errors[0]}")
        decisions = [
            d
            for d in replay(events, policy, timedelta(seconds=delay_seconds))
            if d.identity == case["identity"]
        ]
        verdicts = {d.verdict for d in decisions}
        actual = next((v for v in (CONTAIN, ASK, "alert") if v in verdicts), "none")
        seconds = lost = None
        if case["kind"] == "attack":
            # Clock starts at the first use of the stolen credential, not at detection.
            mine = [e for e in events if e.identity == case["identity"]]
            stop = min((d.decided_at for d in decisions if d.verdict == CONTAIN), default=None)
            if stop:
                seconds = (stop - mine[0].ts).total_seconds()
            lost = len(
                {
                    e.resource
                    for e in mine
                    if e.action == "secret_read"
                    and e.outcome == "success"
                    and (stop is None or e.ts <= stop)
                }
            )
        results.append(
            Result(case["file"], case["kind"], case["expected"], actual, seconds, lost)
        )
    return results

"""Normalized events. Every field is attacker-influenced, so parsing is strict."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

IDENTITY_KINDS = {"service_principal", "managed_identity", "user"}
ACTIONS = {"sign_in", "secret_read", "api_call"}
OUTCOMES = {"success", "failure"}
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_SAFE_RESOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,255}")


class EventError(ValueError):
    """The event does not match the schema."""


@dataclass(frozen=True)
class Event:
    id: str
    ts: datetime
    identity: str
    identity_kind: str
    action: str
    resource: str
    outcome: str
    ip: str


FIELDS = set(Event.__dataclass_fields__)


def parse_event(raw: object) -> Event:
    if not isinstance(raw, dict):
        raise EventError("event must be a JSON object")
    if set(raw) != FIELDS:
        raise EventError(f"fields must be exactly {sorted(FIELDS)}")
    if not all(isinstance(value, str) for value in raw.values()):
        raise EventError("all fields must be strings")
    for name in ("id", "identity"):
        if not _SAFE_ID.fullmatch(raw[name]):
            raise EventError(f"unsafe {name}")
    if not _SAFE_RESOURCE.fullmatch(raw["resource"]) or ".." in raw["resource"]:
        raise EventError("unsafe resource")
    for name, allowed in (
        ("identity_kind", IDENTITY_KINDS),
        ("action", ACTIONS),
        ("outcome", OUTCOMES),
    ):
        if raw[name] not in allowed:
            raise EventError(f"unknown {name}")
    try:
        ts = datetime.fromisoformat(raw["ts"])
        ip = str(ipaddress.ip_address(raw["ip"]))
    except ValueError as exc:
        raise EventError("invalid ts or ip") from exc
    if ts.tzinfo is None:
        raise EventError("ts needs a timezone")
    return Event(**{**raw, "ts": ts, "ip": ip})


def load_events(path: Path) -> tuple[list[Event], list[str]]:
    """Return time-ordered events plus one error per rejected line."""
    events: dict[str, Event] = {}
    errors: list[str] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = parse_event(json.loads(line))
            if event.id in events:
                raise EventError("duplicate id")
        except (EventError, json.JSONDecodeError, RecursionError) as exc:
            errors.append(f"line {number}: {exc}")
            continue
        events[event.id] = event
    return sorted(events.values(), key=lambda e: e.ts), errors

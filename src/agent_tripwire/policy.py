from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path


class PolicyError(ValueError):
    """The policy is invalid. The engine must not start with it."""


@dataclass(frozen=True)
class Policy:
    decoys: frozenset[str] = frozenset()
    protected: frozenset[str] = frozenset()
    trusted_networks: tuple = field(default=())
    sweep_distinct_secrets: int = 5
    sweep_window_seconds: int = 60
    failure_count: int = 6
    failure_window_seconds: int = 60
    correlation_window_seconds: int = 900
    max_containments_per_hour: int = 3

    def is_trusted(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self.trusted_networks)

    @property
    def correlation(self) -> timedelta:
        return timedelta(seconds=self.correlation_window_seconds)


_LISTS = ("decoys", "protected", "trusted_networks")
_DETECTION = (
    "sweep_distinct_secrets",
    "sweep_window_seconds",
    "failure_count",
    "failure_window_seconds",
    "correlation_window_seconds",
)
_SAFETY = ("max_containments_per_hour",)


def load_policy(path: Path) -> Policy:
    """Unknown keys are errors: a typo must never silently disable a control."""
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(str(exc)) from exc
    detection, safety = raw.pop("detection", {}), raw.pop("safety", {})
    for section, allowed in ((raw, _LISTS), (detection, _DETECTION), (safety, _SAFETY)):
        if not isinstance(section, dict) or set(section) - set(allowed):
            raise PolicyError(f"section accepts only these keys: {', '.join(allowed)}")
    for name in _LISTS:
        value = raw.get(name, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise PolicyError(f"{name} must be a list of strings")
    numbers = {**detection, **safety}
    for name, value in numbers.items():
        if type(value) is not int or value < 1:
            raise PolicyError(f"{name} must be a positive integer")
    if not raw.get("decoys"):
        raise PolicyError("configure at least one decoy")
    if set(raw["decoys"]) & set(raw.get("protected", [])):
        raise PolicyError("an identity cannot be both decoy and protected")
    try:
        networks = tuple(ipaddress.ip_network(n) for n in raw.get("trusted_networks", []))
    except ValueError as exc:
        raise PolicyError(str(exc)) from exc
    return Policy(
        decoys=frozenset(raw["decoys"]),
        protected=frozenset(raw.get("protected", [])),
        trusted_networks=networks,
        **numbers,
    )

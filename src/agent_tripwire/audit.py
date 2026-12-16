"""Append-only JSONL where each record hashes the one before it.

The chain exposes edits and reordering. It cannot expose a full rewrite or a
truncated tail by itself: store the head hash somewhere else and verify with it.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

GENESIS = "0" * 64


class AuditError(ValueError):
    """The audit chain is broken."""


def _digest(previous: str, record: dict) -> str:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{previous}{body}".encode()).hexdigest()


def verify(path: Path, expected_head: str | None = None) -> tuple[int, str]:
    head, count = GENESIS, 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            entry = json.loads(line)
            ok = entry["prev"] == head and entry["hash"] == _digest(head, entry["record"])
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise AuditError(f"line {number}: unreadable record") from exc
        if not ok:
            raise AuditError(f"line {number}: chain broken")
        head, count = entry["hash"], count + 1
    if expected_head is not None and head != expected_head:
        raise AuditError("head differs from the stored one: log truncated or rewritten")
    return count, head


def append(path: Path, records: list[dict]) -> str:
    """Verify the existing chain first, so we never extend a tampered log."""
    head = verify(path)[1] if path.exists() else GENESIS
    with path.open("a", encoding="utf-8") as handle:
        for record in records:
            digest = _digest(head, record)
            handle.write(json.dumps({"prev": head, "hash": digest, "record": record}) + "\n")
            head = digest
    return head

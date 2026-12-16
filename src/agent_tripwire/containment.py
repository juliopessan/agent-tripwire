"""Containment plans. v0.1 only describes steps: nothing here can execute them.

Disabling an Entra service principal blocks NEW tokens only. Tokens already
issued keep working, so every plan also cuts access at the resource.
"""

from __future__ import annotations

from dataclasses import dataclass

from .engine import ASK, CONTAIN, Decision


@dataclass(frozen=True)
class Step:
    name: str
    detail: str


_GRAPH = "https://graph.microsoft.com/v1.0"


def build_plan(decision: Decision, decoys: frozenset[str]) -> list[Step]:
    if decision.verdict not in (CONTAIN, ASK):
        return []
    who, steps = decision.identity, []
    steps.append(
        Step("preserve_evidence", f"export credentials, owners, permissions and logs of {who}")
    )
    if who in decoys:
        steps.append(Step("block_source", f"block {decision.ip} at the edge and for workloads"))
        steps.append(Step("find_leak", f"find where the {who} credential was planted and read"))
        return steps
    if decision.identity_kind == "service_principal":
        steps.append(
            Step(
                "disable_identity",
                f'PATCH {_GRAPH}/servicePrincipals/{who} {{"accountEnabled": false}}',
            )
        )
        hold = "keep disabled for at least 90 minutes; issued tokens stay valid until they expire"
    elif decision.identity_kind == "managed_identity":
        steps.append(Step("remove_roles", f"remove Azure role assignments of {who}"))
        hold = "allow up to 24 hours for cached managed identity tokens to expire"
    else:
        steps.append(
            Step("disable_identity", f'PATCH {_GRAPH}/users/{who} {{"accountEnabled": false}}')
        )
        steps.append(Step("revoke_sessions", f"POST {_GRAPH}/users/{who}/revokeSignInSessions"))
        hold = "issued access tokens may stay valid until they expire"
    for vault in sorted({r.split("/")[0] for r in decision.resources}):
        steps.append(Step("cut_resource", f"deny {decision.ip} and {who} on {vault}"))
    for secret in decision.resources:
        steps.append(Step("rotate_secret", f"rotate {secret}: treat it as stolen"))
    steps.append(Step("hold", hold))
    return steps

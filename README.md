# agent-tripwire

Catches stolen credentials being used at machine speed, and plans the containment.

AI attack frameworks such as ARTEX hunt for leaked secrets. Microsoft observed one
agent go [from GitHub to Azure Key Vault data in five minutes](https://blog.gitguardian.com/the-agents-have-now-found-your-secrets-on-github-artex-is-abusing-public-secrets-right-now/).
No ticket queue reacts that fast.

> **v0.1 is simulation only.** It reads a log file and prints the plan. It has no
> network code and cannot change your tenant; a test enforces this.

## Quick start

Python 3.11+, no runtime dependencies.

```bash
pip install -e ".[dev]"
pytest -q
tripwire evaluate                                   # score all scenarios
tripwire run scenarios/attack_decoy_second.jsonl    # see one plan
```

## How it decides

| Signal | Alone | Contains when |
|---|---|---|
| Decoy credential used | contain the source | always, unless the network is trusted |
| Real identity on the decoy's address | contain | the call succeeded and the network is untrusted |
| 5+ distinct secrets in 60 s | alert | the reads came from an untrusted network |
| Secret read from an untrusted network | alert | combined with the sweep above |
| 6+ failures in 60 s | alert | never |

Guardrails:

- **Protected identities and trusted networks** go to a human.
- **Circuit breaker:** after 3 containments in an hour, a human decides.
- **Failed logins never contain anyone.** Otherwise an attacker could lock out your
  workloads just by guessing.
- **No LLM in the decision path.** Logs contain text the attacker controls.

## Disabling the identity is not enough

Microsoft documents that [nothing revokes an app token once it is issued](https://learn.microsoft.com/security/saf/scenarios/minimize-damage/ai-enabled-attacks-secure-app-identities#how-app-tokens-behave);
it stays valid for 60 to 90 minutes by default. So each plan also cuts access at the
resource, rotates every secret that was read, and keeps the identity disabled.

## Results on synthetic data

| Attack | Logs instant | Logs 5 min late |
|---|---|---|
| Decoy used first | 0 s, 0 secrets lost | 300 s, 20 lost |
| Decoy used second | 45 s, 3 lost | 345 s, 20 lost |
| Fast sweep, no decoy | 25 s, 5 lost | 325 s, 30 lost |
| Protected identity | sent to a human | sent to a human |
| Low and slow | **not stopped** | **not stopped** |

None of the 4 benign scenarios was contained. Time runs from the first use of the stolen
credential to the **decision**; carrying out the plan takes longer.

These 9 scenarios were written alongside the rules. They prove the logic works as
designed, not how it performs on real traffic.

**The bottleneck is log latency, not detection.** Measure yours before promising a
response time.

## Known gaps

- Slow theft from one identity, with no decoy touched, only raises an alert.
- An attacker who changes address for every identity defeats the address correlation.
- An attacker inside a trusted network is never contained: a human at best, if a decoy is hit.
- The audit chain exposes edits. To expose a cut or rewritten log, store the head hash
  elsewhere and run `tripwire verify audit.jsonl --head <hash>`.

## Secret scanning

The tripwire catches stolen keys in use. CI also runs
[gitleaks](https://github.com/gitleaks/gitleaks) to catch keys leaked in this repository:

```bash
scripts/secret-scan.sh
```

It first plants a random fake token in a throwaway repository, deletes it, and fails
unless gitleaks finds it in the history. Only then does it scan this repository.

If it finds a secret, revoke the key first. Deleting the file does not invalidate it.

## Event format

One JSON object per line, with exactly these string fields: `id`, `ts` (ISO 8601 with
timezone), `identity`, `identity_kind` (`service_principal`, `managed_identity`, `user`),
`action` (`sign_in`, `secret_read`, `api_call`), `resource`, `outcome` (`success`,
`failure`), `ip`. Anything else is rejected and reported, and the exit code is 2.

For Entra service principals, use the object ID as `identity`.

## Roadmap

1. Planting one decoy: [docs/decoy-entra.md](docs/decoy-entra.md)
2. Read-only connector for real logs, with measured latency
3. Webhook alerts
4. Live containment, one action at a time, each behind human approval first

## Scope

Use it only on systems you own or are authorized to defend. It never attacks back.

Detection ideas worth studying:
[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT).
No code or rules were copied from it.

MIT licensed.

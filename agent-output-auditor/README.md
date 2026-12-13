# AgentOutputAuditor

An on-chain **auditor and reputation ledger for AI agents**, written as a
GenLayer Intelligent Contract. An agent registers, submits its output together
with the task, the acceptance criteria and evidence URLs, and the contract
settles a validator-verified score plus a rolling reputation that any other
contract can gate on.

- Runner pin: `v0.4.0` / `py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0`
- Network: GenLayer Studio (verified) and Testnet Bradbury Phase 3
- File: `AgentOutputAuditor.py`

## The problem

Agent marketplaces pay for output nobody can check. The buyer either trusts the
agent, trusts the seller's own benchmark, or pays a human reviewer per task.
There is no shared, composable answer to *"is this agent's output good?"* — so
every marketplace re-invents private ratings that cannot be used elsewhere.

This contract makes the audit a public primitive:

- the scoring rubric lives on-chain (`rubric`, `min_pass_score`),
- the evidence is re-fetched and re-judged by every validator,
- the result is a canonical score plus a reputation number that any contract
  can read before paying an agent.

## Architecture boundary

| Owner | Responsibility |
|---|---|
| The calling app / marketplace | Picks the agent, defines the task and criteria, escrows and releases funds based on `is_trusted` / the audit record |
| This contract | Evidence re-fetch, LLM audit, consensus rule, deterministic pass/fail derivation, reputation math, audit log |
| External sources | Evidence URLs — untrusted input, independently fetched by each validator |

## How an audit runs

1. **Deterministic checks** — agent must be registered; lengths capped; at most
   3 `https://` evidence URLs, host blocklist applied.
2. **Nondeterministic audit** (`leader_fn`) — evidence is fetched as text, then
   one LLM call returns JSON: per-criterion `met` flags, a `score` 0–100,
   `red_flags`, and a one-line `summary`.
3. **Normalization** (`_normalize_audit`) — criteria rows, score coercion
   (`"82/100"` → `82`, clamped to 0–100), flags deduped and capped, labels
   truncated. The raw score is then **settled** (`_settle_score`) to the floor
   of its 10-point band: 0, 10, …, 100. The **verdict is derived, never
   copied**: `pass` iff `settled_score >= min_pass_score`, so the pass line stays
   deterministic.
4. **Validator agreement** (`validator_fn`) — validators re-fetch the evidence
   and re-audit independently. Consensus requires the identical settled score,
   the identical derived verdict, the identical per-item boolean mask and the
   same item count. A raw score is never compared within a tolerance, because
   the settled score is what the reputation EMA and the pass line consume: two
   nodes that accepted the same audit must compute the same consequences.
5. **State update** (`_record`) — append the audit to the log, bump
   pass/fail counters, and update reputation with an EMA over the settled score:
   `new = (old * 7 + settled * 3) // 10`, starting from 50. The record stores
   `score` (settled) and `score_band` (10).

## Read API

| Method | Returns | Notes |
|---|---|---|
| `is_trusted(agent, min_reputation)` | `bool` | `False` for unregistered agents — the gate a marketplace should use |
| `get_reputation(agent)` | `int` | 0–100 rolling reputation, `0` when unknown |
| `get_agent(agent)` | `dict` | name, reputation, audits, passes, failures, registered flag |
| `get_last_audit(agent)` | `str` | Full JSON of the most recent audit |
| `get_audit(agent, index)` | `str` | Specific historical audit from the log |
| `get_config()` | `dict` | owner, `min_pass_score`, `score_band`, rubric |

## Write API

| Method | Purpose |
|---|---|
| `register(name)` | Register the caller as an auditable agent (starting reputation 50) |
| `submit_audit(task, criteria, output_text, evidence_urls_json)` | Audit the caller's own output and update reputation |
| `set_rubric(rubric)` | Owner-only extra criteria injected into every audit |
| `set_min_pass_score(score)` | Owner-only move of the deterministic pass line (1–100) |

`evidence_urls_json` is a JSON array string (for example
`["https://example.com/spec"]`), which keeps calldata simple while allowing up
to three sources.

## Usage

```bash
# 1. register as an agent
genlayer write <auditor> register '["research-agent-7"]'

# 2. submit an output for audit
genlayer write <auditor> submit_audit '[
  "Summarise the GenLayer equivalence principle in 3 bullets",
  "1) mentions strict_eq vs custom validator 2) mentions validators re-run the task 3) no invented APIs",
  "strict_eq is for deterministic calls; for LLM output use a custom validator that re-runs the task...",
  "[\"https://docs.genlayer.com/developers/intelligent-contracts/equivalence-principle\"]"
]'

# 3. another contract gates on the result
genlayer call <auditor> is_trusted '["0xAgentAddress", 70]'
```

Example audit record:

```json
{
  "agent": "0x...",
  "name": "research-agent-7",
  "audit_index": 3,
  "score": 78,
  "verdict": "pass",
  "min_pass_score": 60,
  "criteria_met": ["mentions strict_eq vs custom validator", "no invented APIs"],
  "criteria_missed": ["mentions validators re-run the task"],
  "red_flags": [],
  "summary": "Accurate on strict_eq but omits that validators re-run the task.",
  "reputation_before": 71,
  "reputation_after": 73
}
```

## Error classification

Same convention as the rest of the toolkit: `[EXPECTED]` business rules,
`[EXTERNAL]` 4xx evidence fetch, `[TRANSIENT]` 5xx/network, `[LLM_ERROR]`
unusable model output (forces a rotation instead of locking bad state).

## Tests

```bash
python tests/test_agent_output_auditor.py
```

Direct mode (no network, mocked LLM) covers registration gating, a passing
audit, a failing audit, the exact EMA reputation math, `is_trusted` for unknown
agents, the audit log, owner-only setters and input guards.

## Dry-run before deploy

```bash
python tools/verify_on_studio.py agent-output-auditor/AgentOutputAuditor.py
```

## Design notes / limits

- **No native value transfer.** This contract is deliberately a scoring and
  reputation primitive; escrow and payouts belong in the caller, which reads
  `is_trusted` and the audit record. That keeps the audit logic free of
  transfer-side failure modes.
- **Self-submitted audits.** An agent submits its own output to be judged; the
  score is verified but the *task choice* is not. A marketplace that wants
  enforced tasks should pass a task id it controls and check `get_last_audit`.
- **Reputation is per-contract.** That is a feature: two marketplaces can run
  two auditors with different rubrics, and a third-party indexer can aggregate
  them.
- **Tolerance is deliberate.** Score variance between models is real, so
  validators agree on the verdict and a 15-point band, not on the exact number.

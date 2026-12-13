# v0.5.0
# { "Depends": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0" }
"""AgentOutputAuditor - verifiable scoring and reputation for AI agents.

Why this exists
--------------
Agent marketplaces pay agents for output nobody can verify. The buyer either
trusts the agent or pays a human reviewer. This contract replaces both with a
validator-verified audit: an agent registers, submits an output together with
the task, the acceptance criteria and evidence URLs, and the contract settles a
canonical score and a rolling reputation that any other contract can query.

Pipeline
--------
    register (address -> name, starting reputation)
      -> submit_audit(task, criteria, output, evidence_urls)
           deterministic checks (lengths, https only, registration)
           nondet block: fetch evidence -> LLM audit -> canonical result
           validators independently re-audit and must agree
      -> reputation EMA update + append-only audit log
      -> other contracts call is_trusted(agent, min_reputation)

Consensus rule
--------------
The contract derives an ordered checklist from the caller's criteria text, and
every validator re-parses the same input, so the list order is identical
everywhere. The model only supplies one boolean per checklist item plus a score.

A raw model score is not a value two honest judges can reproduce, so it is never
settled as-is. The score is quantized to a fixed 10-point band and the band's
floor is the settled score (0, 10, ..., 100). Consensus requires the identical
settled score, the identical derived verdict ("pass" iff the settled score
reaches min_pass_score), and the identical boolean per checklist item. Because
the reputation EMA and the pass/fail line are computed from the settled score -
a value every validator that agrees has computed itself - validators cannot
accept an audit and still disagree about the resulting reputation, so
`is_trusted(agent, threshold)` cannot flip inside a successful consensus round.

Free-text labels are never compared, because two honest judges phrase the same
finding differently and label comparison would fail every real audit. The price
of an exactly reproducible score is 10-point granularity, which is stated in the
read API instead of hiding a per-node number behind an "agreement".
"""

import json
import re

import genlayer as gl
from genlayer.types import *
from genlayer.storage import TreeMap

# --- error classification -------------------------------------------------
ERROR_EXPECTED = "[EXPECTED]"
ERROR_EXTERNAL = "[EXTERNAL]"
ERROR_TRANSIENT = "[TRANSIENT]"
ERROR_LLM = "[LLM_ERROR]"

# Scores are settled in fixed bands: the band floor is the value that reaches
# state, the reputation EMA and the pass/fail line. See the module docstring.
SCORE_BAND = 10
MAX_CHECKLIST = 8
MAX_TASK = 2000
MAX_CRITERIA = 4000
MAX_OUTPUT = 12000
MAX_RUBRIC = 4000
MAX_URLS = 3
MAX_URL = 300
MAX_EVIDENCE_EACH = 3000
MAX_LABEL = 120
MAX_SUMMARY = 400
MAX_NAME = 64
MAX_FLAGS = 5


# --- generic helpers ------------------------------------------------------
def _error_text(err):
    if isinstance(err, gl.vm.UserError):
        return err.data if isinstance(err.data, str) else str(err.data)
    if isinstance(err, gl.vm.VMError):
        return err.message
    return ""


def _handle_leader_error(leaders_res, leader_fn) -> bool:
    leader_msg = _error_text(leaders_res)
    try:
        leader_fn()
        return False
    except gl.vm.UserError as e:
        validator_msg = _error_text(e)
        if validator_msg.startswith(ERROR_EXPECTED) or validator_msg.startswith(ERROR_EXTERNAL):
            return validator_msg == leader_msg
        if validator_msg.startswith(ERROR_TRANSIENT) and leader_msg.startswith(ERROR_TRANSIENT):
            return True
        return False
    except Exception:
        return False


def _dedupe(items):
    seen = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return seen


def _as_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "y", "1", "met", "pass", "satisfied")
    return False


def _coerce_score(value) -> int:
    """LLM scores come back as int, float, or strings like "82/100"."""
    if isinstance(value, dict):
        for key in ("score", "total", "value", "points", "rating"):
            if key in value:
                return _coerce_score(value[key])
        raise gl.vm.UserError(f"{ERROR_LLM} score is a dict without a score key")
    text = str(value).strip().replace("%", "")
    if "/" in text:
        text = text.split("/")[0].strip()
    if text.startswith("="):
        text = text.lstrip("=").strip()
    try:
        score = int(round(float(text)))
    except (TypeError, ValueError):
        raise gl.vm.UserError(f"{ERROR_LLM} non-numeric score: {value!r}")
    if score < 0:
        score = 0
    if score > 100:
        score = 100
    return score


def _settle_score(raw_score: int) -> int:
    """Quantize a judge's raw score to the band floor that is stored and used.

    Everything consequential (verdict, reputation EMA, is_trusted) is computed
    from this value, so two validators that both accept an audit necessarily
    compute the same consequences.
    """
    if raw_score <= 0:
        return 0
    if raw_score >= 100:
        return 100
    return (int(raw_score) // SCORE_BAND) * SCORE_BAND


def _coerce_label(value) -> str:
    text = str(value).strip().replace("\n", " ")
    while "  " in text:
        text = text.replace("  ", " ")
    return text[:MAX_LABEL]


_BULLET = re.compile(r"^(?:[-*+]|\u2022|\d{1,2}[).:]|[a-z][).])\s+", re.IGNORECASE)


def _parse_checklist(criteria: str) -> list:
    """Turn the caller's criteria text into a fixed, ordered checklist.

    Every validator runs this over the same input, so the order is identical on
    every node and the judgments can be compared as a boolean array instead of
    as free-text labels. Returns [] when the text cannot be split into 2..8
    items; the caller then treats the whole text as one criterion.
    """
    items = []
    for raw in (criteria or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        line = _BULLET.sub("", line).strip()
        if line:
            items.append(_coerce_label(line))
    if len(items) < 2 or len(items) > MAX_CHECKLIST:
        return []
    return items


def _require_https(url: str) -> None:
    if not url.startswith("https://"):
        raise gl.vm.UserError(f"{ERROR_EXPECTED} only https:// evidence urls are allowed")
    lowered = url.lower()
    for host in ("localhost", "127.", "0.0.0.0", "[::1]", "169.254.", ".internal", ".local"):
        if host in lowered:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} evidence url host is not allowed: {host}")


def _parse_urls(raw_json: str):
    """Evidence urls arrive as a JSON array string to keep calldata simple."""
    raw_json = (raw_json or "[]").strip()
    if not raw_json:
        return []
    try:
        parsed = json.loads(raw_json)
    except Exception:
        raise gl.vm.UserError(f"{ERROR_EXPECTED} evidence_urls_json is not valid JSON")
    if not isinstance(parsed, list):
        raise gl.vm.UserError(f"{ERROR_EXPECTED} evidence_urls_json must be a JSON array")
    if len(parsed) > MAX_URLS:
        raise gl.vm.UserError(f"{ERROR_EXPECTED} at most {MAX_URLS} evidence urls")
    urls = []
    for item in parsed:
        url = str(item).strip()
        if len(url) > MAX_URL:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} evidence url longer than {MAX_URL}")
        _require_https(url)
        urls.append(url)
    return urls


def _fetch_evidence(urls):
    """Fetch every evidence URL as text. Errors are classified for consensus."""
    blocks = []
    for url in urls:
        try:
            response = gl.nondet.web.get(url)
        except Exception:
            raise gl.vm.UserError(f"{ERROR_TRANSIENT} could not fetch {url[:80]}")
        status = int(getattr(response, "status", 0))
        if status >= 500:
            raise gl.vm.UserError(f"{ERROR_TRANSIENT} {url[:80]} returned {status}")
        if status >= 400:
            raise gl.vm.UserError(f"{ERROR_EXTERNAL} {url[:80]} returned {status}")
        body = response.body
        try:
            text = body.decode("utf-8", "replace")
        except Exception:
            text = str(body)
        blocks.append(text[:MAX_EVIDENCE_EACH])
    return blocks


# --- prompt + normalization ----------------------------------------------
def _build_audit_prompt(task, criteria, output_text, evidence_blocks, rubric, labels) -> str:
    if evidence_blocks:
        evidence = ""
        index = 1
        for block in evidence_blocks:
            evidence = evidence + f"\n[EVIDENCE {index}]\n{block}\n"
            index = index + 1
    else:
        evidence = "\n[no external evidence was provided]\n"

    extra = ""
    if rubric:
        extra = "\nProject rubric that always applies:\n" + rubric + "\n"

    checklist = ""
    index = 1
    for label in labels:
        checklist = checklist + f"{index}. {label}\n"
        index = index + 1

    return f"""You are an independent auditor of an AI agent's output.

TASK given to the agent:
{task}

ACCEPTANCE CRITERIA, as a numbered checklist:
{checklist}
The caller wrote them as:
{criteria}

OUTPUT UNDER AUDIT:
{output_text}

EXTERNAL EVIDENCE the output can be checked against:
{evidence}
{extra}
Rules of evidence:
- Judge the checklist above in the order given; do not reorder, merge, add or
  drop items.
- Credit an item as met only when the output itself or the evidence supports it.
- Any claim that the evidence contradicts must appear in red_flags.
- Missing evidence is not proof of failure, but unsupported claims cannot earn a high score.
- Judge substance, not writing style.

Scoring rubric (0-100):
- 90-100: every item met and supported, no fabricated facts
- 70-89: all major items met, minor gaps
- 40-69: partially met, some unsupported or vague claims
- 0-39: key items missed, contradictory or fabricated content

Answer with JSON only, and make "met" an array of exactly {len(labels)} booleans,
one per checklist item, in the same order:
{{
  "met": [{", ".join(["true"] * len(labels))}],
  "score": 0,
  "red_flags": ["<short flag>"],
  "summary": "<one sentence rationale>"
}}
"""


def _normalize_audit(analysis, min_pass_score: int, labels) -> dict:
    """Map the model's boolean array onto the deterministic checklist.

    The labels come from the contract, never from the model, so every validator
    stores the same criterion names in the same order. The model only decides
    which of them are met.
    """
    if not isinstance(analysis, dict):
        raise gl.vm.UserError(f"{ERROR_LLM} non-dict analysis: {type(analysis).__name__}")

    raw_met = analysis.get("met")
    if raw_met is None:
        raw_met = analysis.get("criteria_met")
    if raw_met is None:
        raw_met = analysis.get("checklist")

    flags_by_item = []
    if isinstance(raw_met, (list, tuple)):
        for row in raw_met:
            if isinstance(row, dict):
                value = False
                for key in ("met", "satisfied", "passed", "ok", "status", "result"):
                    if key in row:
                        value = _as_bool(row[key])
                        break
                flags_by_item.append(value)
            else:
                flags_by_item.append(_as_bool(row))
    elif isinstance(raw_met, dict):
        for label in labels:
            flags_by_item.append(_as_bool(raw_met.get(label, False)))
    else:
        raise gl.vm.UserError(f"{ERROR_LLM} audit returned no met array")

    if len(flags_by_item) != len(labels):
        raise gl.vm.UserError(
            f"{ERROR_LLM} audit returned {len(flags_by_item)} verdicts for {len(labels)} checklist items"
        )

    criteria = []
    met = []
    missed = []
    for index in range(len(labels)):
        label = labels[index]
        is_met = flags_by_item[index]
        criteria.append({"criterion": label, "met": is_met})
        if is_met:
            met.append(label)
        else:
            missed.append(label)

    raw_score = _coerce_score(
        analysis.get("score", analysis.get("total", analysis.get("rating")))
    )
    score = _settle_score(raw_score)

    raw_flags = analysis.get("red_flags")
    if raw_flags is None:
        raw_flags = analysis.get("flags", analysis.get("issues", []))
    if isinstance(raw_flags, str):
        raw_flags = [raw_flags]
    if not isinstance(raw_flags, (list, tuple)):
        raw_flags = []
    flags = []
    for flag in raw_flags:
        text = _coerce_label(flag)
        if text:
            flags.append(text)
    flags = sorted(_dedupe(flags))[:MAX_FLAGS]

    summary = ""
    for key in ("summary", "reasoning", "reason", "verdict_reason"):
        value = analysis.get(key)
        if isinstance(value, str) and value.strip():
            summary = value.strip()[:MAX_SUMMARY]
            break

    verdict = "pass" if score >= min_pass_score else "fail"

    met_mask = 0
    for index in range(len(labels)):
        if flags_by_item[index]:
            met_mask = met_mask | (1 << index)

    return {
        "score": score,
        "verdict": verdict,
        "met_mask": met_mask,
        "item_count": len(labels),
        "criteria": criteria,
        "criteria_met": sorted(met),
        "criteria_missed": sorted(missed),
        "red_flags": flags,
        "summary": summary,
    }


def _audits_agree(leader: dict, validator: dict) -> bool:
    """Validators must reach the same audit, compared on a stable representation.

    The met-criteria comparison is not done on free-text labels: those differ
    between honest judges ("Name the risk" vs "Risk named") and would turn every
    audit into a consensus failure. Instead both sides judge a checklist whose
    order the contract derives deterministically from the caller's input, so the
    per-item booleans can be compared position by position.

    The verdict must match as well, because it is the value a marketplace acts
    on, and only the derived verdict (settled score against min_pass_score)
    counts.

    The settled score itself is compared exactly, not within a tolerance: it is
    the number the reputation EMA and the pass line consume, so "close enough"
    would let a consequential result differ between two nodes that both accepted
    the audit. Settlement happens in `_settle_score`, before this comparison.

    The item count is compared next to the mask on purpose: a mask alone does
    not encode how many items the checklist had, so the size is checked too.
    """
    if str(leader.get("verdict", "")) != str(validator.get("verdict", "")):
        return False

    if int(leader.get("score", -1)) != int(validator.get("score", -2)):
        return False

    return (
        int(leader.get("met_mask", 0)) == int(validator.get("met_mask", 0))
        and int(leader.get("item_count", 0)) == int(validator.get("item_count", 0))
    )


class AgentOutputAuditor(gl.contract.Contract):
    # --- storage ---------------------------------------------------------
    owner: Address
    rubric: str
    min_pass_score: u256
    start_reputation: u256

    names: TreeMap[Address, str]
    reputation: TreeMap[Address, u256]
    audits: TreeMap[Address, u256]
    passes: TreeMap[Address, u256]
    failures: TreeMap[Address, u256]
    last_audit: TreeMap[Address, str]
    audit_log: TreeMap[str, str]

    def __init__(self):
        self.owner = gl.message.sender_address
        self.rubric = ""
        self.min_pass_score = u256(60)
        self.start_reputation = u256(50)

    # --- admin -----------------------------------------------------------
    @gl.public.write
    def set_rubric(self, rubric: str) -> None:
        """Owner-only: extra criteria applied to every audit."""
        if gl.message.sender_address != self.owner:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} only the owner can set the rubric")
        if len(rubric) > MAX_RUBRIC:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} rubric too long (max {MAX_RUBRIC})")
        self.rubric = rubric

    @gl.public.write
    def set_min_pass_score(self, score: int) -> None:
        """Owner-only: move the deterministic pass line (1-100)."""
        if gl.message.sender_address != self.owner:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} only the owner can set the pass score")
        if score < 1 or score > 100:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} min_pass_score must be 1-100")
        self.min_pass_score = u256(score)

    # --- agent lifecycle -------------------------------------------------
    @gl.public.write
    def register(self, name: str) -> None:
        """Register the caller as an auditable agent."""
        name = _coerce_label(name)
        if not name:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} name is required")
        if len(name) > MAX_NAME:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} name too long (max {MAX_NAME})")

        agent = gl.message.sender_address
        self.names[agent] = name
        if agent not in self.reputation:
            self.reputation[agent] = self.start_reputation
            self.audits[agent] = u256(0)
            self.passes[agent] = u256(0)
            self.failures[agent] = u256(0)

    # --- the audit -------------------------------------------------------
    @gl.public.write
    def submit_audit(
        self,
        task: str,
        criteria: str,
        output_text: str,
        evidence_urls_json: str,
    ) -> dict:
        """Audit the caller's own output and update its reputation."""
        agent = gl.message.sender_address
        if agent not in self.names:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} register the agent before submitting")

        task = (task or "").strip()[:MAX_TASK]
        criteria = (criteria or "").strip()[:MAX_CRITERIA]
        output_text = (output_text or "").strip()[:MAX_OUTPUT]
        if not task:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} task is required")
        if not criteria:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} acceptance criteria are required")
        if not output_text:
            raise gl.vm.UserError(f"{ERROR_EXPECTED} output_text is required")

        urls = _parse_urls(evidence_urls_json)
        rubric = self.rubric
        min_pass = int(self.min_pass_score)

        # The checklist order must be identical on every node, so it is derived
        # here from the caller's text rather than invented by the model.
        labels = _parse_checklist(criteria)
        if not labels:
            labels = [_coerce_label(criteria)]

        def leader_fn() -> dict:
            blocks = _fetch_evidence(urls)
            analysis = gl.nondet.exec_prompt(
                _build_audit_prompt(task, criteria, output_text, blocks, rubric, labels),
                response_format="json",
            )
            return _normalize_audit(analysis, min_pass, labels)

        def validator_fn(leaders_res: gl.vm.Result) -> bool:
            if not isinstance(leaders_res, gl.vm.Return):
                return _handle_leader_error(leaders_res, leader_fn)
            leader = leaders_res.calldata
            if not isinstance(leader, dict):
                return False
            return _audits_agree(leader, leader_fn())

        agreed = gl.vm.run_nondet(leader_fn, validator_fn)
        return self._record(agent, agreed, min_pass)

    # --- internal --------------------------------------------------------
    def _record(self, agent, audit: dict, min_pass: int) -> dict:
        score = int(audit["score"])
        verdict = audit["verdict"]

        total = int(self.audits.get(agent, u256(0))) + 1
        self.audits[agent] = u256(total)

        if verdict == "pass":
            self.passes[agent] = u256(int(self.passes.get(agent, u256(0))) + 1)
        else:
            self.failures[agent] = u256(int(self.failures.get(agent, u256(0))) + 1)

        old_reputation = int(self.reputation.get(agent, self.start_reputation))
        new_reputation = (old_reputation * 7 + score * 3) // 10
        self.reputation[agent] = u256(new_reputation)

        record = {
            "agent": agent.as_hex,
            "name": self.names.get(agent, ""),
            "audit_index": total,
            "score": score,
            "score_band": SCORE_BAND,
            "verdict": verdict,
            "min_pass_score": min_pass,
            "criteria": audit["criteria"],
            "criteria_met": audit["criteria_met"],
            "criteria_missed": audit["criteria_missed"],
            "red_flags": audit["red_flags"],
            "summary": audit["summary"],
            "reputation_before": old_reputation,
            "reputation_after": new_reputation,
        }

        encoded = json.dumps(record, sort_keys=True)
        self.last_audit[agent] = encoded
        self.audit_log[agent.as_hex + ":" + str(total)] = encoded
        return record

    # --- read API --------------------------------------------------------
    @gl.public.view
    def get_reputation(self, agent: str) -> int:
        """Rolling reputation 0-100 (0 for unknown agents)."""
        return int(self.reputation.get(Address(agent), u256(0)))

    @gl.public.view
    def is_trusted(self, agent: str, min_reputation: int) -> bool:
        """Gate helper for other contracts: reputation, not adjectives."""
        address = Address(agent)
        if address not in self.names:
            return False
        return int(self.reputation.get(address, u256(0))) >= min_reputation

    @gl.public.view
    def get_agent(self, agent: str) -> dict:
        address = Address(agent)
        if address not in self.names:
            return {"registered": False}
        return {
            "registered": True,
            "name": self.names.get(address, ""),
            "reputation": int(self.reputation.get(address, u256(0))),
            "audits": int(self.audits.get(address, u256(0))),
            "passes": int(self.passes.get(address, u256(0))),
            "failures": int(self.failures.get(address, u256(0))),
        }

    @gl.public.view
    def get_last_audit(self, agent: str) -> str:
        return self.last_audit.get(Address(agent), "")

    @gl.public.view
    def get_audit(self, agent: str, index: int) -> str:
        key = Address(agent).as_hex + ":" + str(int(index))
        return self.audit_log.get(key, "")

    @gl.public.view
    def get_config(self) -> dict:
        return {
            "owner": self.owner.as_hex,
            "min_pass_score": int(self.min_pass_score),
            "score_band": SCORE_BAND,
            "rubric": self.rubric,
        }

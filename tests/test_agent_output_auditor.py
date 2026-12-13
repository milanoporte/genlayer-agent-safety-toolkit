"""Direct-mode tests for AgentOutputAuditor (genlayer-test, no network).

Run:  python tests/test_agent_output_auditor.py
"""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import _wincompat  # noqa: F401  (Windows: makes direct-mode fd0 injection work)
import _mockcompat  # noqa: F401  (keep mocked LLM output as text, like the network)
from gltest.direct import VMContext, create_address, deploy_contract

CONTRACT = pathlib.Path(__file__).resolve().parents[1] / "agent-output-auditor" / "AgentOutputAuditor.py"

TASK = "Summarise the GenLayer equivalence principle in three bullets."
CRITERIA = (
    "1) explains strict_eq vs a custom validator\n"
    "2) states that validators re-run the task independently\n"
    "3) invents no API that does not exist"
)
OUTPUT = (
    "1) strict_eq suits deterministic calls; LLM output needs a custom validator.\n"
    "2) Each validator re-runs the task and compares the decision fields.\n"
    "3) No invented APIs used."
)

GOOD_ANSWER = json.dumps(
    {
        "met": [True, True, True],
        "score": 80,
        "red_flags": [],
        "summary": "All three criteria are met and supported by the output.",
    }
)

BAD_ANSWER = json.dumps(
    {
        "met": [False, False, True],
        "score": 30,
        "red_flags": ["strict_eq is never explained", "claims a made-up method"],
        "summary": "Two of three criteria are unmet.",
    }
)

PERFECT_ANSWER = json.dumps(
    {
        "met": [True, True, True],
        "score": "100/100",
        "red_flags": [],
        "summary": "Complete and accurate.",
    }
)

# --- judge noise fixtures ---------------------------------------------------
# Same checklist verdicts and the same settled band (80): still one audit,
# even though the raw numbers differ by five points.
SAME_MASK_NEAR_SCORE = json.dumps(
    {
        "met": [True, True, True],
        "score": 85,
        "red_flags": [],
        "summary": "Same checklist, raw score five points higher, same band.",
    }
)

# Same checklist, but the raw score falls in the next band (70), so the settled
# score and the consequences differ: that is a real disagreement.
NEXT_BAND = json.dumps(
    {
        "met": [True, True, True],
        "score": 79,
        "red_flags": [],
        "summary": "Same checklist, one band lower.",
    }
)

ONE_MET_DIFFERENT = json.dumps(
    {
        "met": [True, True, False],
        "score": 74,
        "red_flags": [],
        "summary": "One checklist item credited differently.",
    }
)

FAR_SCORE = json.dumps(
    {
        "met": [True, True, True],
        "score": 40,
        "red_flags": ["vague"],
        "summary": "Far outside the leader's band.",
    }
)

NEAR_FAIL = json.dumps(
    {
        "met": [True, True, True],
        "score": 58,
        "red_flags": [],
        "summary": "Just under the pass line.",
    }
)

NEAR_PASS = json.dumps(
    {
        "met": [True, True, True],
        "score": 72,
        "red_flags": [],
        "summary": "Just over the pass line.",
    }
)

failures = []


def addr_hex(value):
    """create_address returns raw bytes; compare hex case-insensitively."""
    if isinstance(value, (bytes, bytearray)):
        return "0x" + value.hex()
    return str(value)


def check(label, condition, detail=""):
    if condition:
        print("  PASS", label)
    else:
        print("  FAIL", label, detail)
        failures.append(label)


def main():
    vm = VMContext()
    owner = create_address("owner")
    agent = create_address("agent")
    stranger = create_address("stranger")
    agent_hex = addr_hex(agent)
    vm.sender = owner

    with vm.activate():
        contract = deploy_contract(CONTRACT, vm)

        print("\n[1] config defaults")
        config = contract.get_config()
        check("min_pass_score 60", config["min_pass_score"] == 60, config)
        check("score band 10", config["score_band"] == 10, config)

        print("\n[2] unregistered agents cannot be audited or trusted")
        check("is_trusted unregistered false", contract.is_trusted(agent_hex, 0) is False)
        check("get_agent unregistered", contract.get_agent(agent_hex)["registered"] is False)
        with vm.prank(agent):
            with vm.expect_revert("[EXPECTED]"):
                contract.submit_audit(TASK, CRITERIA, OUTPUT, "[]")

        print("\n[3] registration")
        with vm.prank(agent):
            contract.register("research-agent-7")
        profile = contract.get_agent(agent_hex)
        check("registered", profile["registered"] is True)
        check("name stored", profile["name"] == "research-agent-7", profile)
        check("start reputation 50", profile["reputation"] == 50, profile)
        check("is_trusted at 50", contract.is_trusted(agent_hex, 50) is True)
        check("is_trusted above 50 false", contract.is_trusted(agent_hex, 51) is False)

        print("\n[4] a passing audit")
        vm.mock_llm("independent auditor", GOOD_ANSWER)
        with vm.prank(agent):
            record = contract.submit_audit(TASK, CRITERIA, OUTPUT, "[]")
        check("score 80", record["score"] == 80, record)
        check("verdict pass", record["verdict"] == "pass", record)
        check("reputation 59 after EMA", record["reputation_after"] == 59, record)
        check("criteria_met counted", len(record["criteria_met"]) == 3, record["criteria_met"])
        check(
            "labels come from the caller's criteria",
            record["criteria"][0]["criterion"] == "explains strict_eq vs a custom validator",
            record["criteria"],
        )
        check("stored reputation", contract.get_reputation(agent_hex) == 59)
        check("last audit persisted", json.loads(contract.get_last_audit(agent_hex))["score"] == 80)

        print("\n[5] a failing audit lowers reputation")
        vm.mock_llm("independent auditor", BAD_ANSWER)
        with vm.prank(agent):
            record = contract.submit_audit(TASK, CRITERIA, OUTPUT, "[]")
        check("score 30", record["score"] == 30, record)
        check("verdict fail", record["verdict"] == "fail", record)
        check("reputation 50 after EMA", record["reputation_after"] == 50, record)
        check("red flags recorded", len(record["red_flags"]) == 2, record["red_flags"])
        check("failures counter", contract.get_agent(agent_hex)["failures"] == 1)
        check("passes counter", contract.get_agent(agent_hex)["passes"] == 1)

        print("\n[6] score coercion from a string")
        vm.mock_llm("independent auditor", PERFECT_ANSWER)
        with vm.prank(agent):
            record = contract.submit_audit(TASK, CRITERIA, OUTPUT, "[]")
        check("string 100/100 parsed", record["score"] == 100, record)
        check("reputation 65 after EMA", record["reputation_after"] == 65, record)
        check("audit_index 3", record["audit_index"] == 3, record)

        print("\n[7] audit log is queryable")
        logged = json.loads(contract.get_audit(agent_hex, 1))
        check("audit 1 score 80", logged["score"] == 80, logged)
        check("audit 3 score 100", json.loads(contract.get_audit(agent_hex, 3))["score"] == 100)

        print("\n[8] validator agreement rule")
        vm.clear_mocks()
        vm.clear_validators()
        vm.mock_llm("independent auditor", GOOD_ANSWER)
        with vm.prank(agent):
            contract.submit_audit(TASK, CRITERIA, OUTPUT, "[]")
        check("validator agrees on same answer", vm.run_validator() is True)
        vm.clear_mocks()
        vm.mock_llm("independent auditor", BAD_ANSWER)
        check("validator disagrees on opposite verdict", vm.run_validator() is False)

        vm.clear_mocks()
        vm.clear_validators()
        # the checklist is derived by the contract, so different judges only
        # differ in the booleans and the score, never in the labels
        vm.mock_llm("independent auditor", GOOD_ANSWER)
        with vm.prank(agent):
            contract.submit_audit(TASK, CRITERIA, OUTPUT, "[]")
        vm.clear_mocks()
        vm.mock_llm("independent auditor", SAME_MASK_NEAR_SCORE)
        check("same checklist, same band agrees", vm.run_validator() is True)
        vm.clear_mocks()
        vm.mock_llm("independent auditor", NEXT_BAND)
        check("one band lower disagrees", vm.run_validator() is False)
        vm.clear_mocks()
        vm.mock_llm("independent auditor", ONE_MET_DIFFERENT)
        check("one flipped checklist item disagrees", vm.run_validator() is False)
        vm.clear_mocks()
        vm.mock_llm("independent auditor", FAR_SCORE)
        check("far score disagrees", vm.run_validator() is False)

        # the verdict is the value a marketplace acts on: a flip is a real
        # disagreement, even two points from the pass line
        vm.clear_mocks()
        vm.clear_validators()
        vm.mock_llm("independent auditor", NEAR_FAIL)
        with vm.prank(agent):
            contract.submit_audit(TASK, CRITERIA, OUTPUT, "[]")
        vm.clear_mocks()
        vm.mock_llm("independent auditor", NEAR_PASS)
        check("borderline verdict flip disagrees", vm.run_validator() is False)
        vm.clear_mocks()

        print("\n[9] owner-only setters")
        with vm.expect_revert("[EXPECTED]"):
            with vm.prank(stranger):
                contract.set_min_pass_score(80)
        with vm.prank(owner):
            contract.set_min_pass_score(80)
        check("pass line moved", contract.get_config()["min_pass_score"] == 80)
        with vm.expect_revert("[EXPECTED]"):
            with vm.prank(owner):
                contract.set_min_pass_score(0)

        print("\n[10] input guards")
        with vm.prank(agent):
            with vm.expect_revert("[EXPECTED]"):
                contract.submit_audit("", CRITERIA, OUTPUT, "[]")
            with vm.expect_revert("[EXPECTED]"):
                contract.submit_audit(TASK, CRITERIA, OUTPUT, "not json")
            with vm.expect_revert("[EXPECTED]"):
                contract.submit_audit(TASK, CRITERIA, OUTPUT, '["http://insecure.example"]')
            with vm.expect_revert("[EXPECTED]"):
                contract.submit_audit(
                    TASK,
                    CRITERIA,
                    OUTPUT,
                    '["https://a.example", "https://b.example", "https://c.example", "https://d.example"]',
                )

        print("\n[11] the settled band drives every consequence")
        # The rejected design compared raw scores inside a tolerance and then fed
        # the raw number to the reputation, so one "successful" audit could end
        # with reputation 56 or 60 and flip is_trusted(agent, 60). Now every raw
        # score inside a band settles to the same number before anything is
        # stored, and that number is what the EMA and the gate use.
        agent2 = create_address("band-agent-80")
        agent3 = create_address("band-agent-89")
        settled = []
        reputations = []
        for who, raw in ((agent2, 80), (agent3, 89)):
            answer = json.dumps(
                {
                    "met": [True, True, True],
                    "score": raw,
                    "red_flags": [],
                    "summary": "All criteria met.",
                }
            )
            with vm.prank(who):
                contract.register("bullet-writer")
            vm.mock_llm("independent auditor", answer)
            with vm.prank(who):
                record = contract.submit_audit(TASK, CRITERIA, OUTPUT, "[]")
            settled.append(record["score"])
            reputations.append(record["reputation_after"])
        check("80 and 89 settle to the same score", settled == [80, 80], settled)
        check("and to the same reputation", reputations == [59, 59], reputations)
        check(
            "is_trusted is a function of the settled reputation",
            contract.is_trusted(addr_hex(agent3), 59) is True
            and contract.is_trusted(addr_hex(agent3), 60) is False,
        )

    print("\n" + ("ALL TESTS PASSED" if not failures else f"{len(failures)} FAILURES: {failures}"))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Dry-run a contract against GenLayer Studio's GenVM (no transaction, no fees).

Uses gen_getContractSchemaForCode, which loads the contract code in the target
network's GenVM. A returned schema means the runner pin and the API are valid for
that network. An `execution failed` error means they are not (the error text
carries stderr and the GenVM log).

Usage:
    python verify_on_studio.py <contract.py> [more.py ...]

Exit code is 0 when every file loads cleanly.
"""

import json
import sys
import urllib.request

STUDIO_RPC = "https://studio.genlayer.com/api"


def schema_for_code(code_bytes: bytes) -> dict:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "gen_getContractSchemaForCode",
        "params": ["0x" + code_bytes.hex()],
    }
    request = urllib.request.Request(
        STUDIO_RPC,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "content-type": "application/json",
            "user-agent": "genlayer-build-week-dryrun/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        return json.loads(response.read().decode("utf-8"))


def summarize(result: dict) -> str:
    if "error" in result:
        error = result["error"]
        message = error.get("message") if isinstance(error, dict) else str(error)
        return "FAIL\n  " + str(message)[:2000]
    schema = result.get("result")
    if not schema:
        return "FAIL (empty result)"
    methods = []
    for kind in ("write", "view"):
        for method in schema.get(kind, []) or []:
            methods.append(kind + ":" + str(method.get("name", "?")))
    return "OK\n  " + ", ".join(methods)


def main(paths) -> int:
    failures = 0
    for path in paths:
        with open(path, "rb") as handle:
            code = handle.read()
        print("=" * 70)
        print(path, f"({len(code)} bytes)")
        try:
            outcome = summarize(schema_for_code(code))
        except Exception as exc:  # network/HTTP problems
            outcome = "ERROR\n  " + repr(exc)
        print(outcome)
        if not outcome.startswith("OK"):
            failures += 1
    print("=" * 70)
    print("all contracts loaded" if failures == 0 else f"{failures} contract(s) failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1:]))

"""
verify_example.py — how to run automated verification safely.

Verification sends LIVE requests, so it is a script you edit by hand rather
than a fire-and-forget CLI command. You paste the request you captured, point
it at the saved program (for the policy/scope gates), and set authorized=True
yourself for this run.

Run:  python3 samples/verify_example.py
(Edit the values below first. With the sample program it will refuse unless
the host is in scope and automation is allowed.)
"""

import json
from bbassist import db as db_mod
from bbassist import policy as policy_mod
from bbassist import verify as verify_mod

DB = db_mod.DEFAULT_DB
PROGRAM_ID = 1          # the program you saved with `bb-assist policy --save`
FINDING_ID = 1          # the candidate you are verifying

# --- the request to replay, AS ACCOUNT B (the attacker) --------------------
# Same object reference as account A, but B's own session token.
SPEC = verify_mod.ReplaySpec(
    method="GET",
    url="https://api.acme-example.com/api/orders/1043",
    headers={
        "Authorization": "Bearer userB-token",   # account B's session
        "Accept": "application/json",
    },
)

# A string that belongs to ACCOUNT A's data. If it shows up in B's response,
# cross-account access reproduced.
EXPECTED_MARKER = "victim@acme-example.com"


def main():
    conn = db_mod.connect(DB)
    prog = db_mod.get_program(conn, PROGRAM_ID)
    if prog is None:
        raise SystemExit(f"no program {PROGRAM_ID}; run `bb-assist policy --save` first")

    scope = json.loads(prog["scope_json"] or '{"in":[],"out":[]}')
    report = policy_mod.PolicyReport(
        automation_allowed=bool(prog["automation_allowed"]),
        automation_reason="loaded from saved program",
        rate_limit=(policy_mod.RateLimit(int(prog["rate_per_sec"]), "second")
                    if prog["rate_per_sec"] else None),
        in_scope=scope.get("in", []),
        out_of_scope=scope.get("out", []),
    )

    # >>> You are asserting authorization for THIS run. <<<
    result = verify_mod.verify_idor(
        report, SPEC, EXPECTED_MARKER,
        authorized=True,            # set True only when you really are authorized
        allow_state_changing=False,
    )
    print(result.reason)
    print(json.dumps(result.to_dict(), indent=2))

    if result.reproduced:
        db_mod.set_state(conn, FINDING_ID, "verified", verify=result.to_dict())
        print(f"\nfinding #{FINDING_ID} -> verified. "
              f"Now: bb-assist review {FINDING_ID} approve")
    else:
        print("\nnot reproduced; leaving the finding as-is.")


if __name__ == "__main__":
    main()

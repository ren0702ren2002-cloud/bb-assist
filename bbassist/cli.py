"""
cli.py — command line entry point.

Pipeline (each step is explicit; nothing chains automatically to submission):

  bb-assist policy   <policy.txt> [--program NAME] [--platform P] [--save]
  bb-assist triage   <burp.xml> --program-id N
  bb-assist list     [--state STATE]
  bb-assist show     <finding_id>
  bb-assist review   <finding_id> (approve|reject) [--note ...]
  bb-assist draft    <finding_id> [-o out.md]
  bb-assist mark     <finding_id> (drafted|submitted)
  bb-assist status

'verify' is intentionally NOT a one-liner CLI command: it sends live
requests, so it is driven from a small script you edit (see
samples/verify_example.py) where you paste captured requests and set
authorized=True yourself.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import policy as policy_mod
from . import triage as triage_mod
from . import report as report_mod
from . import db as db_mod
from . import llm as llm_mod


def _cmd_policy(args):
    text = open(args.policy_file, encoding="utf-8", errors="replace").read()
    rep = policy_mod.analyze(text)
    print(rep.gate_summary())
    print()
    if rep.in_scope:
        print("In-scope (extracted — verify against the real policy):")
        for s in rep.in_scope:
            print(f"  + {s}")
    if rep.out_of_scope:
        print("Out-of-scope:")
        for s in rep.out_of_scope:
            print(f"  - {s}")

    if getattr(args, "explain", False):
        res = llm_mod.summarize_policy(text)
        print("\n--- LLM plain-language summary ---")
        print(res.text if res.ok else f"(LLM unavailable: {res.disabled_reason})")

    if args.save:
        conn = db_mod.connect(args.db)
        pid = db_mod.add_program(
            conn,
            name=args.program or "unnamed",
            platform=args.platform or "",
            automation_allowed=rep.automation_allowed,
            rate_per_sec=(rep.rate_limit.per_second() if rep.rate_limit else None),
            scope={"in": rep.in_scope, "out": rep.out_of_scope},
        )
        print(f"\nsaved as program id {pid}")
        if not rep.automation_allowed:
            print("NOTE: automation NOT allowed -> verify step will refuse to run "
                  "for this program.")


def _cmd_triage(args):
    items = triage_mod.parse_burp(args.burp_file)
    cands = triage_mod.detect(items)
    print(f"parsed {len(items)} HTTP items; {len(cands)} candidate(s) found\n")

    conn = None
    if args.program_id is not None:
        conn = db_mod.connect(args.db)
        prog = db_mod.get_program(conn, args.program_id)
        if prog is None:
            print(f"error: no program with id {args.program_id}", file=sys.stderr)
            sys.exit(2)

    for i, c in enumerate(cands, 1):
        fid = ""
        if conn is not None:
            new_id = db_mod.add_finding(conn, args.program_id, c)
            fid = f" [finding #{new_id}]"
        print(f"{i}. [{c.severity_hint.upper():6}] {c.kind}{fid}")
        print(f"   url : {c.url}")
        print(f"   why : {c.why}")
        if c.evidence:
            print(f"   ev  : {c.evidence}")
        print(f"   check:\n      " + c.check.replace("\n", "\n      "))
        print()

    if conn is not None:
        print(f"stored {len(cands)} candidate(s) under program {args.program_id}.")
        print("next: verify by hand (or with a verify script), then "
              "`bb-assist review <id> approve`.")


def _cmd_list(args):
    conn = db_mod.connect(args.db)
    rows = db_mod.findings(conn, args.state)
    if not rows:
        print("(no findings)")
        return
    for r in rows:
        print(f"#{r['id']:<4} {r['state']:<10} {r['severity_hint']:<7} "
              f"{r['kind']:<10} {r['url']}")


def _cmd_show(args):
    conn = db_mod.connect(args.db)
    r = db_mod.get_finding(conn, args.finding_id)
    if r is None:
        print("not found", file=sys.stderr)
        sys.exit(2)
    d = dict(r)
    for k in ("id", "program_id", "kind", "severity_hint", "state", "url"):
        print(f"{k:14}: {d.get(k)}")
    print(f"{'why':14}: {d.get('why')}")
    print(f"{'evidence':14}: {d.get('evidence')}")
    print(f"{'check_steps':14}:\n{d.get('check_steps')}")
    if d.get("verify_json"):
        print(f"{'verify':14}: {d.get('verify_json')}")
    if d.get("note"):
        print(f"{'note':14}: {d.get('note')}")


def _cmd_review(args):
    conn = db_mod.connect(args.db)
    r = db_mod.get_finding(conn, args.finding_id)
    if r is None:
        print("not found", file=sys.stderr)
        sys.exit(2)
    if args.decision == "approve":
        # guard: encourage verification first
        if r["state"] == "candidate" and not args.force:
            print("refusing to approve a raw candidate. Verify it first, or pass "
                  "--force if you have manually confirmed it.", file=sys.stderr)
            sys.exit(3)
        db_mod.set_state(conn, args.finding_id, "approved", note=args.note)
        print(f"#{args.finding_id} -> approved")
    else:
        db_mod.set_state(conn, args.finding_id, "rejected", note=args.note)
        print(f"#{args.finding_id} -> rejected")


def _cmd_draft(args):
    conn = db_mod.connect(args.db)
    r = db_mod.get_finding(conn, args.finding_id)
    if r is None:
        print("not found", file=sys.stderr)
        sys.exit(2)
    try:
        md = report_mod.build_draft(dict(r))
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(3)
    if getattr(args, "polish", False):
        res = llm_mod.polish_draft(md)
        if res.ok:
            md = res.text
        else:
            print(f"(LLM polish unavailable: {res.disabled_reason}; "
                  "using plain draft)", file=sys.stderr)
    if args.out:
        open(args.out, "w", encoding="utf-8").write(md)
        print(f"draft written to {args.out}")
    else:
        print(md)
    if r["state"] == "approved":
        db_mod.set_state(conn, args.finding_id, "drafted")


def _cmd_mark(args):
    conn = db_mod.connect(args.db)
    db_mod.set_state(conn, args.finding_id, args.new_state, note=args.note)
    print(f"#{args.finding_id} -> {args.new_state}")


def _cmd_status(args):
    conn = db_mod.connect(args.db)
    counts = db_mod.counts_by_state(conn)
    if not counts:
        print("(no findings yet)")
        return
    order = ["candidate", "verified", "approved", "drafted", "submitted", "rejected"]
    for st in order:
        if st in counts:
            print(f"{st:<10}: {counts[st]}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bb-assist", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=db_mod.DEFAULT_DB, help="sqlite db path")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("policy", help="analyze a program policy (safety gate)")
    sp.add_argument("policy_file")
    sp.add_argument("--program")
    sp.add_argument("--platform")
    sp.add_argument("--save", action="store_true")
    sp.add_argument("--explain", action="store_true",
                    help="add an LLM plain-language summary (needs ANTHROPIC_API_KEY)")
    sp.set_defaults(func=_cmd_policy)

    st = sub.add_parser("triage", help="parse a Burp export and surface candidates")
    st.add_argument("burp_file")
    st.add_argument("--program-id", type=int)
    st.set_defaults(func=_cmd_triage)

    sl = sub.add_parser("list", help="list findings")
    sl.add_argument("--state")
    sl.set_defaults(func=_cmd_list)

    ss = sub.add_parser("show", help="show one finding")
    ss.add_argument("finding_id", type=int)
    ss.set_defaults(func=_cmd_show)

    sr = sub.add_parser("review", help="approve or reject a finding")
    sr.add_argument("finding_id", type=int)
    sr.add_argument("decision", choices=["approve", "reject"])
    sr.add_argument("--note")
    sr.add_argument("--force", action="store_true")
    sr.set_defaults(func=_cmd_review)

    sd = sub.add_parser("draft", help="generate a report draft (approved only)")
    sd.add_argument("finding_id", type=int)
    sd.add_argument("-o", "--out")
    sd.add_argument("--polish", action="store_true",
                    help="LLM wording polish, facts/placeholders preserved "
                         "(needs ANTHROPIC_API_KEY)")
    sd.set_defaults(func=_cmd_draft)

    sm = sub.add_parser("mark", help="set lifecycle state")
    sm.add_argument("finding_id", type=int)
    sm.add_argument("new_state", choices=sorted(db_mod.VALID_STATES))
    sm.add_argument("--note")
    sm.set_defaults(func=_cmd_mark)

    su = sub.add_parser("status", help="counts by state")
    su.set_defaults(func=_cmd_status)

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()

# bb-assist

A **human-in-the-loop** bug bounty support tool. Automation does the slow work;
you make every decision that matters. Standard library only — no install, no
external dependencies.

> **What this is not:** it is not an autopilot. It does not find programs,
> attack targets, or submit reports on its own. Tools that do those things get
> your account banned (AI-slop reports) and can cross into unauthorized access.
> This tool is built so your own effort shrinks to **meaningful final
> confirmation + clicking submit yourself** — not so it disappears.

## The pipeline

```
policy ──▶ triage ──▶ [verify] ──▶ review ──▶ draft ──▶ (you submit) ──▶ mark
 gate      find         prove        YOU       fill         manually       track
           candidates   reproduce    approve   gaps
```

| Step | Who | What |
|------|-----|------|
| `policy` | auto | Reads a program's policy text. **Safety gate**: is automated testing allowed? rate limit? scope? "Not mentioned" = not allowed. |
| `triage` | auto | Reads a Burp export *you captured* and surfaces ranked candidate findings (IDOR, broken access control, SSRF, JWT weakness, info leak, open redirect). Never touches the target. |
| `verify` | auto, gated | Replays a captured request to mechanically check reproduction. Refuses unless policy allows automation, host is in scope, and you pass `authorized=True`. Read-only methods by default. |
| `review` | **you** | Approve or reject. Raw candidates can't be approved without `--force` or a prior verify. |
| `draft` | auto | Generates a report draft — **approved findings only**. Marks `[YOU: ...]` where your judgment is required. |
| submit | **you** | You submit on the platform yourself. The tool never does. |
| `mark` | you | Record `submitted`, and later the outcome. |

## Quick start

```bash
# 1. Analyze a program policy and save it (the safety gate)
python3 -m bbassist policy samples/sample_policy.txt --program "Acme" --platform hackerone --save

# 2. Triage a Burp export you captured yourself
python3 -m bbassist triage samples/sample_burp.xml --program-id 1

# 3. (verify by hand, or edit samples/verify_example.py and run it)
python3 samples/verify_example.py

# 4. Approve what you confirmed
python3 -m bbassist review 1 approve --note "confirmed cross-account access"

# 5. Generate a report draft
python3 -m bbassist draft 1 -o report_1.md

# 6. You submit it on the platform, then:
python3 -m bbassist mark 1 submitted

python3 -m bbassist status
```

## Finding states

`candidate → verified → approved → drafted → submitted` (any state → `rejected`).
Nothing is ever auto-advanced to `submitted`.

## The safety gates (enforced in code)

1. **Policy gate** — `verify` refuses unless the saved program has
   `automation_allowed = True`.
2. **Scope gate** — every target host must match an in-scope entry and no
   out-of-scope entry (wildcards supported).
3. **Authorization gate** — you pass `authorized=True` per run, by hand.
4. **Rate limit** — capped to the policy's stated limit (default 1 req/s).
5. **Method gate** — state-changing methods (POST/PUT/PATCH/DELETE) need an
   explicit `allow_state_changing=True`.

## Detectors (in `triage.py`)

Deterministic heuristics — offline and testable. Each output is a *hypothesis*
for you to confirm, never a confirmed bug:

- **IDOR** — numeric/UUID object references returning user data
- **Broken access control** — admin/internal paths returning 200
- **SSRF** — URL-valued params (`url=`, `redirect_uri=`, `webhook=`, …) a server may fetch
- **JWT weakness** — `alg:none`, or HS256 worth checking for a weak secret
- **Info leak** — API keys, AWS keys, JWTs, private IPs, stack traces in responses
- **Open redirect** — redirect params reflected into a 3xx `Location`

## Optional LLM layer (`llm.py`)

A *suggestion* layer, never authoritative. It needs `ANTHROPIC_API_KEY` and the
`anthropic` SDK; without them, every call degrades gracefully and the tool keeps
working offline.

```bash
python3 -m bbassist policy samples/sample_policy.txt --explain   # plain-language policy summary
python3 -m bbassist draft 1 --polish                             # wording polish, facts preserved
```

It can summarize policies, suggest extra hypotheses, and polish draft prose. It
**cannot** decide scope, approve findings, or trigger verification — the gates
and your approval stay in control. Your target data is only sent when you have
set the key yourself.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Honest expectations

- Most candidates will be duplicates or non-issues at first. That is normal.
- The tool makes you *faster per target*; it does not replace the skill of
  judging whether a finding is real. Build that skill in parallel
  (PortSwigger Web Security Academy, etc.).
- Only run `verify` against programs whose policy explicitly permits automated
  testing, and stay within scope and rate limits.

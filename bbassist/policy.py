"""
policy.py — Safety gate.

Parses a bug bounty program's policy text and extracts:
  - whether automated testing/scanning is allowed
  - any stated rate limit
  - in-scope / out-of-scope targets

This is the FIRST gate. If automation is not explicitly allowed, the
verify step must refuse to run. "Not mentioned" is treated as "not allowed".

No network access here: you paste the policy text you read yourself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Optional


# Phrases that signal automation is explicitly permitted.
_ALLOW_PATTERNS = [
    r"automated\s+testing\s+is\s+(?:allowed|permitted|ok)",
    r"automated\s+scann?ing\s+is\s+(?:allowed|permitted)",
    r"you\s+may\s+use\s+automated\s+tools",
    r"automated\s+tools\s+are\s+(?:allowed|permitted)",
    r"scanners?\s+are\s+(?:allowed|permitted)",
]

# Phrases that signal automation is forbidden. These WIN over allow phrases.
_DENY_PATTERNS = [
    r"no\s+automated\s+scann?ing",
    r"automated\s+(?:tools|scann?ing|testing)\s+(?:is|are)\s+(?:not\s+allowed|prohibited|forbidden|disallowed)",
    r"do\s+not\s+use\s+automated",
    r"manual\s+testing\s+only",
    r"no\s+scanners?",
    r"automated\s+scanners?\s+are\s+(?:not|prohibited|forbidden)",
]

# Rate limit, e.g. "max 5 requests/second", "rate limit of 10 req/s",
# "no more than 20 requests per minute".
_RATE_PATTERNS = [
    r"(\d+)\s*(?:requests?|req)\s*(?:/|per)\s*(second|sec|s)\b",
    r"(\d+)\s*(?:requests?|req)\s*(?:/|per)\s*(minute|min|m)\b",
    r"max(?:imum)?\s+(?:of\s+)?(\d+)\s*(?:requests?|req)",
]


@dataclass
class RateLimit:
    value: int
    unit: str  # "second" or "minute"

    def per_second(self) -> float:
        return self.value if self.unit == "second" else self.value / 60.0


@dataclass
class PolicyReport:
    automation_allowed: bool
    automation_reason: str
    rate_limit: Optional[RateLimit]
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    raw_matched_allow: list[str] = field(default_factory=list)
    raw_matched_deny: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    def gate_summary(self) -> str:
        lines = []
        verdict = "ALLOWED" if self.automation_allowed else "NOT ALLOWED"
        lines.append(f"Automated verification: {verdict}")
        lines.append(f"  reason: {self.automation_reason}")
        if self.rate_limit:
            lines.append(
                f"  rate limit: {self.rate_limit.value}/{self.rate_limit.unit} "
                f"(~{self.rate_limit.per_second():.2f} req/s)"
            )
        else:
            lines.append("  rate limit: not stated -> use a conservative 1 req/s")
        lines.append(f"  in-scope entries: {len(self.in_scope)}")
        lines.append(f"  out-of-scope entries: {len(self.out_of_scope)}")
        return "\n".join(lines)


def _find_scope(text: str) -> tuple[list[str], list[str]]:
    """Very simple scope extraction.

    Looks for lines/blocks under headings that look like 'in scope' /
    'out of scope', and collects domain-ish and URL-ish tokens. This is a
    helper, not an authority: you must still read the real policy.
    """
    in_scope: list[str] = []
    out_scope: list[str] = []

    # token that looks like a domain or wildcard domain or URL
    token_re = re.compile(
        r"(?:https?://)?(?:\*\.)?[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+(?:/\S*)?",
        re.IGNORECASE,
    )

    bucket = None  # None | "in" | "out"
    for raw_line in text.splitlines():
        line = raw_line.strip()
        low = line.lower()
        if not line:
            continue
        if re.search(r"out[\s\-]*of[\s\-]*scope|not\s+in\s+scope|excluded", low):
            bucket = "out"
            continue
        if re.search(r"\bin[\s\-]*scope\b|\btargets?\b|\bscope\b", low):
            bucket = "in"
            continue
        if bucket is None:
            continue
        for m in token_re.findall(line):
            tok = m.strip().strip(".,;:()[]")
            if "." not in tok:
                continue
            if bucket == "in" and tok not in in_scope:
                in_scope.append(tok)
            elif bucket == "out" and tok not in out_scope:
                out_scope.append(tok)
    return in_scope, out_scope


def _find_rate(text: str) -> Optional[RateLimit]:
    low = text.lower()
    for pat in _RATE_PATTERNS:
        m = re.search(pat, low)
        if not m:
            continue
        value = int(m.group(1))
        unit = "second"
        if m.lastindex and m.lastindex >= 2:
            u = m.group(2)
            unit = "minute" if u.startswith(("m", "min")) else "second"
        return RateLimit(value=value, unit=unit)
    return None


def analyze(text: str) -> PolicyReport:
    low = text.lower()

    matched_allow = [p for p in _ALLOW_PATTERNS if re.search(p, low)]
    matched_deny = [p for p in _DENY_PATTERNS if re.search(p, low)]

    if matched_deny:
        allowed = False
        reason = "policy explicitly forbids automation"
    elif matched_allow:
        allowed = True
        reason = "policy explicitly allows automation"
    else:
        allowed = False
        reason = "automation not mentioned -> treated as NOT allowed (safe default)"

    rate = _find_rate(text)
    in_scope, out_scope = _find_scope(text)

    return PolicyReport(
        automation_allowed=allowed,
        automation_reason=reason,
        rate_limit=rate,
        in_scope=in_scope,
        out_of_scope=out_scope,
        raw_matched_allow=matched_allow,
        raw_matched_deny=matched_deny,
    )


def host_in_scope(report: PolicyReport, host: str) -> bool:
    """Return True only if host matches an in-scope entry and matches no
    out-of-scope entry. Wildcards like *.example.com are supported."""
    host = host.lower().strip()
    host = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0]

    def matches(entry: str) -> bool:
        e = re.sub(r"^https?://", "", entry.lower()).split("/")[0].split(":")[0]
        if e.startswith("*."):
            base = e[2:]
            return host == base or host.endswith("." + base)
        return host == e

    if any(matches(e) for e in report.out_of_scope):
        return False
    return any(matches(e) for e in report.in_scope)

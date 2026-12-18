"""
verify.py — the one module that talks to a target, and the most guarded one.

It replays a request you captured, OPTIONALLY swapping in a second account's
credentials, to mechanically check whether a hypothesis (e.g. an IDOR)
reproduces. This is what lets your own work shrink to "final confirmation":
the tool gathers the proof, you judge it.

Hard gates, all enforced here:
  1. The program's policy must have automation_allowed == True.
  2. Every target host must be in scope (policy.host_in_scope).
  3. You must pass explicit authorization (authorized=True) each run.
  4. Requests are rate-limited to the policy's stated limit (default 1 req/s).
  5. Read-only methods only by default (GET/HEAD/OPTIONS). Anything that can
     change state (POST/PUT/PATCH/DELETE) requires allow_state_changing=True.

If any gate fails, it raises and sends nothing.
"""

from __future__ import annotations

import time
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from typing import Optional

from . import policy as policy_mod


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class GateError(RuntimeError):
    """Raised when a safety gate blocks a verification run."""


@dataclass
class ReplaySpec:
    method: str
    url: str
    headers: dict
    body: Optional[bytes] = None


@dataclass
class VerifyResult:
    reproduced: bool
    reason: str
    status_a: Optional[int] = None
    status_b: Optional[int] = None
    len_a: Optional[int] = None
    len_b: Optional[int] = None
    overlap_note: str = ""
    sent_hosts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__


class RateLimiter:
    def __init__(self, per_sec: float):
        self.min_interval = 1.0 / max(per_sec, 0.01)
        self._last = 0.0

    def wait(self):
        now = time.monotonic()
        delta = now - self._last
        if delta < self.min_interval:
            time.sleep(self.min_interval - delta)
        self._last = time.monotonic()


def _check_gates(report: policy_mod.PolicyReport, specs: list[ReplaySpec],
                 authorized: bool, allow_state_changing: bool) -> float:
    if not authorized:
        raise GateError(
            "authorized=False: you must explicitly confirm you are authorized "
            "to test these targets for this run."
        )
    if not report.automation_allowed:
        raise GateError(
            "policy gate: automated verification is NOT allowed for this program "
            f"({report.automation_reason}). Refusing to send any request."
        )
    for spec in specs:
        host = urllib_host(spec.url)
        if not policy_mod.host_in_scope(report, host):
            raise GateError(f"scope gate: host '{host}' is not in scope. Refusing.")
        if spec.method.upper() not in SAFE_METHODS and not allow_state_changing:
            raise GateError(
                f"method gate: '{spec.method}' can change state. Re-run with "
                "allow_state_changing=True only if you understand the impact."
            )
    rate = report.rate_limit.per_second() if report.rate_limit else 1.0
    return rate


def urllib_host(url: str) -> str:
    from urllib.parse import urlparse
    return (urlparse(url).hostname or "").lower()


def _send(spec: ReplaySpec, timeout: float = 15.0) -> tuple[Optional[int], bytes]:
    req = urllib.request.Request(
        spec.url, data=spec.body, method=spec.method.upper(), headers=spec.headers
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return None, str(e).encode()


def verify_idor(report: policy_mod.PolicyReport,
                spec_as_account_b: ReplaySpec,
                expected_marker: str,
                *,
                authorized: bool = False,
                allow_state_changing: bool = False) -> VerifyResult:
    """Replay account A's object request using account B's session.

    `expected_marker` is a string that belongs to account A's data (e.g. A's
    email). If B's response contains it, cross-account access reproduced.
    """
    rate = _check_gates(report, [spec_as_account_b], authorized, allow_state_changing)
    limiter = RateLimiter(rate)

    limiter.wait()
    status_b, body_b = _send(spec_as_account_b)
    text_b = body_b.decode("utf-8", errors="replace")

    reproduced = bool(expected_marker) and expected_marker in text_b and status_b == 200
    reason = (
        "account B received account A's data marker -> IDOR reproduced"
        if reproduced else
        "marker not present in B's response (or non-200); not reproduced"
    )
    return VerifyResult(
        reproduced=reproduced,
        reason=reason,
        status_b=status_b,
        len_b=len(body_b),
        overlap_note=f"marker '{expected_marker[:24]}...' {'FOUND' if reproduced else 'absent'}",
        sent_hosts=[urllib_host(spec_as_account_b.url)],
    )


def verify_access(report: policy_mod.PolicyReport,
                  spec_low_priv: ReplaySpec,
                  *,
                  authorized: bool = False,
                  allow_state_changing: bool = False) -> VerifyResult:
    """Replay a privileged-looking request with a low-priv / no session.
    A 200 means the access control is broken."""
    rate = _check_gates(report, [spec_low_priv], authorized, allow_state_changing)
    limiter = RateLimiter(rate)
    limiter.wait()
    status, body = _send(spec_low_priv)
    reproduced = status == 200
    return VerifyResult(
        reproduced=reproduced,
        reason=("low-privilege request returned 200 -> broken access control"
                if reproduced else f"returned {status}; access appears enforced"),
        status_b=status,
        len_b=len(body),
        sent_hosts=[urllib_host(spec_low_priv.url)],
    )

"""
llm.py — OPTIONAL suggestion layer.

An LLM can make the human faster, but it never gets authority here. It can:
  - summarize a long policy into plain language
  - propose extra hypotheses from an HTTP exchange
  - polish the prose of a draft you already approved

It can NOT: decide scope, approve a finding, or trigger verification. Those
stay with the deterministic gates and with you.

Design:
  - No hard dependency. If the `anthropic` SDK and ANTHROPIC_API_KEY are both
    present, calls go to the API. Otherwise every function returns a clear
    "LLM disabled" stub so the rest of the tool keeps working offline.
  - Target data you paste in is sensitive. Nothing is sent unless you have
    explicitly enabled the layer (env var set). The caller decides.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional


DEFAULT_MODEL = "claude-sonnet-4-5"  # adjust to a model you have access to


@dataclass
class LLMResult:
    ok: bool
    text: str
    disabled_reason: Optional[str] = None


def is_enabled() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY")) and _sdk_available()


def _sdk_available() -> bool:
    try:
        import anthropic  # noqa: F401
        return True
    except Exception:
        return False


def _disabled() -> LLMResult:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        reason = "ANTHROPIC_API_KEY not set"
    elif not _sdk_available():
        reason = "anthropic SDK not installed (pip install anthropic)"
    else:
        reason = "LLM layer disabled"
    return LLMResult(ok=False, text="", disabled_reason=reason)


def _call(system: str, user: str, model: str = DEFAULT_MODEL,
          max_tokens: int = 1024) -> LLMResult:
    if not is_enabled():
        return _disabled()
    try:
        import anthropic
        client = anthropic.Anthropic()
        msg = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        parts = [b.text for b in msg.content if getattr(b, "type", "") == "text"]
        return LLMResult(ok=True, text="\n".join(parts).strip())
    except Exception as e:
        return LLMResult(ok=False, text="", disabled_reason=f"LLM call failed: {e}")


# --- public helpers --------------------------------------------------------

_POLICY_SYS = (
    "You summarize bug bounty program policies for a security researcher. "
    "Be concise and factual. Never invent rules not present in the text. "
    "Call out automation rules, rate limits, scope, and anything prohibited."
)


def summarize_policy(policy_text: str) -> LLMResult:
    return _call(_POLICY_SYS,
                 "Summarize this policy in <=8 bullet points:\n\n" + policy_text)


_HYPO_SYS = (
    "You are a web security assistant. Given one HTTP request/response, suggest "
    "up to 3 concrete vulnerability HYPOTHESES worth MANUAL checking. For each, "
    "give the check step. These are hypotheses, not confirmed bugs. Do not "
    "suggest anything requiring access outside the user's authorized scope, and "
    "do not provide weaponized exploit payloads — describe the test at a high level."
)


def suggest_hypotheses(request: str, response: str) -> LLMResult:
    user = (f"REQUEST:\n{request[:3000]}\n\nRESPONSE:\n{response[:3000]}\n\n"
            "List hypotheses and how to check each by hand.")
    return _call(_HYPO_SYS, user)


_POLISH_SYS = (
    "You edit a security vulnerability report for clarity and professionalism. "
    "Keep every technical fact exactly as given. Do not add claims, do not "
    "inflate severity, and keep any [YOU: ...] placeholders intact so the author "
    "still fills them in."
)


def polish_draft(draft_markdown: str) -> LLMResult:
    return _call(_POLISH_SYS,
                 "Improve wording only, preserving all facts and placeholders:\n\n"
                 + draft_markdown,
                 max_tokens=2048)

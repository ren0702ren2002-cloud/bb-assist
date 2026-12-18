"""
triage.py — Read a Burp Suite export you captured yourself and surface
candidate findings, ranked by how worth-checking they look.

This NEVER touches the target. It only reads an HTTP(S) history export you
already have. Burp stores request/response as base64 inside <item> elements.

Output: a list of Candidate objects. Each is a hypothesis for YOU to verify
by hand — not a confirmed bug.
"""

from __future__ import annotations

import base64
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class HttpItem:
    url: str
    host: str
    method: str
    path: str
    status: Optional[int]
    request: str
    response: str


@dataclass
class Candidate:
    kind: str            # "idor" | "auth" | "info-leak"
    severity_hint: str   # "low" | "medium" | "high"
    url: str
    why: str             # why this looks interesting
    evidence: str        # short snippet backing the hypothesis
    check: str           # concrete manual step to confirm/deny

    def to_dict(self) -> dict:
        return asdict(self)


def _text(b64: Optional[str]) -> str:
    if not b64:
        return ""
    try:
        return base64.b64decode(b64).decode("utf-8", errors="replace")
    except Exception:
        return b64 or ""


def parse_burp(xml_path: str) -> list[HttpItem]:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    items: list[HttpItem] = []
    for item in root.findall(".//item"):
        def get(tag: str) -> str:
            el = item.find(tag)
            return el.text if el is not None and el.text else ""

        url = get("url")
        host = get("host")
        method = get("method")
        path = get("path")
        status_raw = get("status")
        status = int(status_raw) if status_raw.isdigit() else None

        req_el = item.find("request")
        resp_el = item.find("response")
        req_b64 = None
        resp_b64 = None
        if req_el is not None:
            req_b64 = req_el.text if req_el.get("base64") in (None, "true", "") else None
            if req_el.get("base64") == "false":
                req = req_el.text or ""
            else:
                req = _text(req_el.text)
        else:
            req = ""
        if resp_el is not None:
            if resp_el.get("base64") == "false":
                resp = resp_el.text or ""
            else:
                resp = _text(resp_el.text)
        else:
            resp = ""

        items.append(
            HttpItem(
                url=url, host=host, method=method or "GET", path=path,
                status=status, request=req, response=resp,
            )
        )
    return items


# --- detectors --------------------------------------------------------------

# numeric or UUID identifiers in a path or query
_NUMERIC_ID = re.compile(r"/(\d{1,})(?:/|$|\?)")
_ID_PARAM = re.compile(r"[?&](user_?id|account|uid|id|order_?id|customer)=([^&\s]+)", re.I)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)

# secrets / internal info leaking in responses
_SECRET_PATTERNS = [
    ("API key / token", re.compile(r"(?:api[_-]?key|secret|access[_-]?token)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}", re.I)),
    ("AWS key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private IP", re.compile(r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b")),
    ("Stack trace", re.compile(r"(?:Traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)|\.php on line \d+)")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
]

_AUTH_HEADER = re.compile(r"^(authorization|cookie):", re.I | re.M)

# parameters whose value is a URL and that often feed a server-side fetch -> SSRF
_SSRF_PARAM = re.compile(
    r"[?&](url|uri|dest|destination|redirect|redirect_uri|next|return|return_url|"
    r"callback|webhook|feed|target|to|image_url|img|load|fetch|proxy|site|host)="
    r"(https?(?::|%3a)[^&\s]+|%2f%2f[^&\s]+)",
    re.I,
)

# parameters that commonly drive a redirect -> open redirect
_REDIRECT_PARAM = re.compile(
    r"[?&](redirect|redirect_uri|redirect_url|return|return_url|returnto|next|url|"
    r"dest|destination|continue|goto|forward|out|link)=([^&\s]+)",
    re.I,
)

# JWTs anywhere in a request (header or body)
_JWT = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*")

# a redirect response whose Location echoes an attacker-controllable value
_LOCATION = re.compile(r"^location:\s*(\S+)", re.I | re.M)


def _looks_like_data_response(resp: str) -> bool:
    """A 200 response that returns a JSON object / user-ish fields."""
    head_json = re.search(r"\{\s*\"", resp)
    fields = re.search(r"\"(email|name|phone|address|balance|ssn|token)\"", resp, re.I)
    return bool(head_json and fields)


def _b64url_decode(seg: str) -> str:
    import base64 as _b64
    pad = "=" * (-len(seg) % 4)
    try:
        return _b64.urlsafe_b64decode(seg + pad).decode("utf-8", errors="replace")
    except Exception:
        return ""


def detect(items: list[HttpItem]) -> list[Candidate]:
    candidates: list[Candidate] = []

    for it in items:
        # --- IDOR hypotheses -------------------------------------------
        id_in_path = _NUMERIC_ID.search(it.path or it.url)
        id_in_param = _ID_PARAM.search(it.url)
        uuid_ref = _UUID.search(it.url)

        authed = bool(_AUTH_HEADER.search(it.request))
        data_resp = _looks_like_data_response(it.response)

        if (id_in_path or id_in_param) and it.status == 200 and data_resp:
            ref = (id_in_path.group(1) if id_in_path
                   else f"{id_in_param.group(1)}={id_in_param.group(2)}")
            sev = "high" if authed else "medium"
            candidates.append(Candidate(
                kind="idor",
                severity_hint=sev,
                url=it.url,
                why=(f"Object reference '{ref}' with a 200 data response. "
                     "If a second account can read it, this is an IDOR."),
                evidence=_snippet(it.response),
                check=(
                    "1. Log in as user A, capture this request.\n"
                    "2. Log in as user B, replay the SAME request but with A's id.\n"
                    "3. If B receives A's data -> confirmed IDOR."
                ),
            ))
        elif uuid_ref and it.status == 200 and data_resp:
            candidates.append(Candidate(
                kind="idor",
                severity_hint="low",
                url=it.url,
                why=("UUID object reference returning data. UUIDs are hard to "
                     "guess, so impact is lower, but still check cross-account access."),
                evidence=_snippet(it.response),
                check="Replay with user B's session against user A's UUID.",
            ))

        # --- broken access control ------------------------------------
        if re.search(r"/(admin|internal|manage|dashboard|config)(/|$)", it.path or it.url, re.I):
            if it.status == 200:
                candidates.append(Candidate(
                    kind="auth",
                    severity_hint="high",
                    url=it.url,
                    why=("Admin/internal-looking path returned 200. Check whether "
                         "a low-privilege or unauthenticated user can reach it."),
                    evidence=f"HTTP {it.status} {it.method} {it.path}",
                    check=("Replay this request with a normal-user session, then "
                           "with no session. If either gets 200 -> broken access control."),
                ))

        # --- info leak -------------------------------------------------
        for label, pat in _SECRET_PATTERNS:
            m = pat.search(it.response)
            if m:
                candidates.append(Candidate(
                    kind="info-leak",
                    severity_hint="medium" if label in ("Private IP", "Stack trace") else "high",
                    url=it.url,
                    why=f"Response appears to leak: {label}.",
                    evidence=_snippet(it.response, around=m.start()),
                    check=("Confirm the value is real and sensitive (not a public "
                           "placeholder), and that it is exposed to unintended users."),
                ))

        # --- SSRF hypotheses ------------------------------------------
        # A 3xx means the param drove a redirect, not a server-side fetch;
        # that is handled by the open-redirect detector instead.
        is_redirect = it.status in (301, 302, 303, 307, 308)
        ssrf = _SSRF_PARAM.search(it.url) if not is_redirect else None
        if ssrf:
            candidates.append(Candidate(
                kind="ssrf",
                severity_hint="high",
                url=it.url,
                why=(f"Parameter '{ssrf.group(1)}' takes a URL that the server may "
                     "fetch. If it fetches attacker-controlled hosts, this is SSRF."),
                evidence=f"param {ssrf.group(1)}={_snippet(ssrf.group(2), width=80)}",
                check=(
                    "1. Point the parameter at a collaborator/listener you control.\n"
                    "2. If the server connects to it, SSRF is confirmed.\n"
                    "3. Then test internal targets ONLY if policy allows "
                    "(e.g. http://169.254.169.254/ cloud metadata)."
                ),
            ))

        # --- open redirect --------------------------------------------
        redir = _REDIRECT_PARAM.search(it.url)
        loc = _LOCATION.search(it.response)
        if redir and it.status in (301, 302, 303, 307, 308) and loc:
            val = redir.group(2)
            located = loc.group(1)
            # the Location header reflects (part of) the parameter value
            reflected = val and (val[:12] in located or "http" in located.lower())
            if reflected:
                candidates.append(Candidate(
                    kind="open-redirect",
                    severity_hint="low",
                    url=it.url,
                    why=(f"Parameter '{redir.group(1)}' is reflected into the "
                         f"redirect Location ({it.status}). Likely open redirect."),
                    evidence=f"Location: {_snippet(located, width=100)}",
                    check=("Set the parameter to https://evil.example/ and confirm "
                           "the response redirects off-site. Higher impact if it "
                           "bypasses an OAuth/login redirect allowlist."),
                ))

        # --- JWT weaknesses -------------------------------------------
        jwt = _JWT.search(it.request)
        if jwt:
            token = jwt.group(0)
            header_seg = token.split(".")[0]
            header_json = _b64url_decode(header_seg)
            alg_none = re.search(r'"alg"\s*:\s*"none"', header_json, re.I)
            alg_hs = re.search(r'"alg"\s*:\s*"HS256"', header_json, re.I)
            if alg_none:
                candidates.append(Candidate(
                    kind="jwt",
                    severity_hint="high",
                    url=it.url,
                    why='JWT header declares "alg":"none" — signature may not be verified.',
                    evidence=_snippet(header_json, width=120),
                    check=("Forge a token with alg=none and an elevated claim "
                           "(e.g. role=admin). If accepted -> auth bypass."),
                ))
            elif alg_hs:
                candidates.append(Candidate(
                    kind="jwt",
                    severity_hint="low",
                    url=it.url,
                    why=("JWT uses HS256 (symmetric). Worth checking for a weak/"
                         "guessable signing secret, and for alg-confusion if the "
                         "server also accepts RS256."),
                    evidence=_snippet(header_json, width=120),
                    check=("Try cracking the secret offline (e.g. a wordlist against "
                           "the captured token). Never brute-force the live server."),
                ))

    # rank: high > medium > low, and by kind on ties
    order_sev = {"high": 0, "medium": 1, "low": 2}
    order_kind = {"idor": 0, "auth": 1, "ssrf": 2, "jwt": 3,
                  "info-leak": 4, "open-redirect": 5}
    candidates.sort(key=lambda c: (order_sev[c.severity_hint], order_kind[c.kind]))
    return candidates


def _snippet(text: str, around: int = 0, width: int = 160) -> str:
    if not text:
        return ""
    start = max(0, around - width // 2)
    end = min(len(text), start + width)
    s = text[start:end].replace("\n", " ").replace("\r", " ")
    return (("..." if start > 0 else "") + s + ("..." if end < len(text) else "")).strip()

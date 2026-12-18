"""
db.py — local SQLite storage for findings and their lifecycle.

State machine for a finding:
    candidate -> verified -> approved -> drafted -> submitted
    (any state) -> rejected
Nothing is ever auto-submitted; 'submitted' is set by you after you click
submit on the platform yourself.
"""

from __future__ import annotations

import sqlite3
import json
import time
from pathlib import Path
from typing import Optional


DEFAULT_DB = str(Path.home() / ".bb-assist" / "bb.sqlite3")

SCHEMA = """
CREATE TABLE IF NOT EXISTS programs (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    platform TEXT,
    automation_allowed INTEGER NOT NULL DEFAULT 0,
    rate_per_sec REAL,
    scope_json TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    program_id INTEGER,
    kind TEXT NOT NULL,
    severity_hint TEXT,
    url TEXT NOT NULL,
    why TEXT,
    evidence TEXT,
    check_steps TEXT,
    state TEXT NOT NULL DEFAULT 'candidate',
    verify_json TEXT,
    note TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    FOREIGN KEY(program_id) REFERENCES programs(id)
);
"""

VALID_STATES = {
    "candidate", "verified", "approved", "drafted", "submitted", "rejected",
}


def connect(path: str = DEFAULT_DB) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def add_program(conn, name, platform, automation_allowed, rate_per_sec, scope) -> int:
    cur = conn.execute(
        "INSERT INTO programs(name, platform, automation_allowed, rate_per_sec, "
        "scope_json, created_at) VALUES (?,?,?,?,?,?)",
        (name, platform, int(bool(automation_allowed)), rate_per_sec,
         json.dumps(scope), time.time()),
    )
    conn.commit()
    return cur.lastrowid


def add_finding(conn, program_id, c) -> int:
    now = time.time()
    cur = conn.execute(
        "INSERT INTO findings(program_id, kind, severity_hint, url, why, evidence, "
        "check_steps, state, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?, 'candidate', ?, ?)",
        (program_id, c.kind, c.severity_hint, c.url, c.why, c.evidence,
         c.check, now, now),
    )
    conn.commit()
    return cur.lastrowid


def set_state(conn, finding_id: int, state: str, note: Optional[str] = None,
              verify: Optional[dict] = None):
    if state not in VALID_STATES:
        raise ValueError(f"invalid state: {state}")
    conn.execute(
        "UPDATE findings SET state=?, note=COALESCE(?, note), "
        "verify_json=COALESCE(?, verify_json), updated_at=? WHERE id=?",
        (state, note, json.dumps(verify) if verify else None, time.time(), finding_id),
    )
    conn.commit()


def findings(conn, state: Optional[str] = None) -> list[sqlite3.Row]:
    if state:
        return list(conn.execute(
            "SELECT * FROM findings WHERE state=? ORDER BY "
            "CASE severity_hint WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, id",
            (state,),
        ))
    return list(conn.execute("SELECT * FROM findings ORDER BY id"))


def get_finding(conn, finding_id: int) -> Optional[sqlite3.Row]:
    row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    return row


def get_program(conn, program_id: int) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM programs WHERE id=?", (program_id,)).fetchone()


def counts_by_state(conn) -> dict:
    out = {}
    for row in conn.execute("SELECT state, COUNT(*) n FROM findings GROUP BY state"):
        out[row["state"]] = row["n"]
    return out

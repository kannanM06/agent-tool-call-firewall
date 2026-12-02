import json
import re
import sqlite3
from datetime import datetime, timezone

SENSITIVE_KEY = re.compile(r"(?i)(password|api[_-]?key|token|secret)")

SCHEMA = """
CREATE TABLE IF NOT EXISTS tool_calls (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            TEXT NOT NULL,
    session_id    TEXT,
    agent_id      TEXT,
    tool          TEXT NOT NULL,
    args_redacted TEXT,
    verdict       TEXT NOT NULL,
    rule_id       TEXT,
    reason        TEXT,
    approved_by   TEXT,
    executed      INTEGER,
    latency_ms    REAL
)
"""


def redact(obj):
    """Hide secret values so the log never leaks them."""
    if isinstance(obj, dict):
        return {
            k: "***REDACTED***" if SENSITIVE_KEY.search(str(k)) else redact(v)
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj


class AuditLogger:
    def __init__(self, db_path="audit.db"):
        self.db_path = db_path
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(SCHEMA)

    def log(self, call, decision, executed, latency_ms, approved_by=None):
        args_json = json.dumps(redact(call.args), default=str)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """INSERT INTO tool_calls
                   (ts, session_id, agent_id, tool, args_redacted, verdict,
                    rule_id, reason, approved_by, executed, latency_ms)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    call.session_id,
                    call.agent_id,
                    call.tool,
                    args_json,
                    decision.verdict.value,
                    decision.rule_id,
                    decision.reason,
                    approved_by,
                    1 if executed else 0,
                    round(latency_ms, 3),
                ),
            )

    def fetch_all(self):
        with sqlite3.connect(self.db_path) as conn:
            return conn.execute(
                "SELECT id, tool, verdict, rule_id, executed, latency_ms, args_redacted "
                "FROM tool_calls ORDER BY id"
            ).fetchall()
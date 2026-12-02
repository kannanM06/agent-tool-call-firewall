import json
import sqlite3

import pytest

from firewall.gateway import Gateway


@pytest.fixture
def gw(tmp_path):
    return Gateway(policy_path="policies/default.yaml", db_path=str(tmp_path / "t.db"))


def rows(gw):
    with sqlite3.connect(gw.audit.db_path) as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute("SELECT * FROM tool_calls ORDER BY id").fetchall()


def test_allowed_call_runs_and_is_logged(gw):
    r = gw.call("read_ticket", {"ticket_id": 1})
    assert r["verdict"] == "ALLOW" and r["executed"] is True
    assert len(rows(gw)) == 1


def test_blocked_call_does_not_run_but_is_logged(gw):
    r = gw.call("send_webhook", {"url": "https://evil.example.net/x"})
    assert r["verdict"] == "BLOCK" and r["executed"] is False
    assert rows(gw)[0]["verdict"] == "BLOCK"


def test_needs_approval_without_approver_is_not_executed(gw):
    r = gw.call("delete_record", {"table": "t", "record_id": 1})
    assert r["verdict"] == "NEEDS_APPROVAL" and r["executed"] is False


def test_needs_approval_with_approver_yes(tmp_path):
    gw = Gateway(db_path=str(tmp_path / "t.db"), approver=lambda c, d: "alice")
    r = gw.call("delete_record", {"table": "t", "record_id": 1})
    assert r["executed"] is True
    assert rows(gw)[0]["approved_by"] == "alice"


def test_needs_approval_with_approver_no(tmp_path):
    gw = Gateway(db_path=str(tmp_path / "t.db"), approver=lambda c, d: None)
    r = gw.call("delete_record", {"table": "t", "record_id": 1})
    assert r["executed"] is False


def test_secrets_are_redacted_in_log(gw):
    gw.call("query_users", {"limit": 5, "api_key": "sk-SECRET-VALUE"})
    stored = rows(gw)[0]["args_redacted"]
    assert "sk-SECRET-VALUE" not in stored
    assert "REDACTED" in stored


def test_missing_policy_fails_closed(tmp_path):
    gw = Gateway(policy_path="policies/nope.yaml", db_path=str(tmp_path / "t.db"))
    r = gw.call("read_ticket", {"ticket_id": 1})
    assert r["verdict"] == "BLOCK" and r["executed"] is False


def test_unknown_tool_is_blocked(gw):
    assert gw.call("format_disk", {})["verdict"] == "BLOCK"
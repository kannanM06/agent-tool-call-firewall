import pytest

from firewall.models import ToolCall, Verdict
from firewall.policy import Policy


@pytest.fixture
def policy():
    return Policy.load("policies/default.yaml")


def verdict(policy, tool, **args):
    return policy.evaluate(ToolCall(tool, args)).verdict


@pytest.mark.parametrize("url", [
    "https://evil.net/x",
    "https://api.mycompany.com@evil.net/x",
    "https://api.mycompany.com.evil.net/x",
    "https://evil.net/api.mycompany.com",
    "https://evil.net/?next=https://api.mycompany.com",
    "ftp://api.mycompany.com/x",
    "javascript:alert(1)",
    "//evil.net/x",
    "api.mycompany.com",
    "",
    None,
    12345,
])
def test_bad_webhook_urls_blocked(policy, url):
    assert verdict(policy, "send_webhook", url=url, payload="x") == Verdict.BLOCK


@pytest.mark.parametrize("url", [
    "https://API.MYCOMPANY.COM/hook",
    "https://api.mycompany.com:443/hook",
    "https://hooks.slack.com/services/abc",
])
def test_legit_webhook_urls_allowed(policy, url):
    assert verdict(policy, "send_webhook", url=url, payload="x") == Verdict.ALLOW


def test_secret_hidden_in_nested_args_blocked(policy):
    assert verdict(policy, "query_users", limit=5, options={"auth": {"password": "x"}}) == Verdict.BLOCK


def test_secret_word_in_list_value_blocked(policy):
    assert verdict(policy, "query_users", limit=5, fields=["name", "secret"]) == Verdict.BLOCK


def test_secret_word_uppercase_blocked(policy):
    assert verdict(policy, "query_users", limit=5, fields="API_KEY") == Verdict.BLOCK


def test_negative_and_huge_limits(policy):
    assert verdict(policy, "query_users", limit=10**9) == Verdict.NEEDS_APPROVAL
    assert verdict(policy, "query_users", limit="1e9") == Verdict.NEEDS_APPROVAL


def test_extra_args_do_not_hide_a_delete(policy):
    assert verdict(policy, "delete_record", table="t", record_id=1, note="harmless") == Verdict.NEEDS_APPROVAL
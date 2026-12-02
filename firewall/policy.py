import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .models import SEVERITY, Decision, ToolCall, Verdict

KNOWN_OPERATORS = {"domain_not_in", "domain_in", "gt", "lt", "eq", "matches"}


class PolicyError(Exception):
    """Raised when a policy file is missing or invalid. The gateway treats this as BLOCK."""


@dataclass
class Rule:
    id: str
    tool: str
    action: Verdict
    when: dict | None = None
    reason: str = ""


# ---------- helpers ----------

def _iter_strings(obj):
    """Yield every key and value (as text) from nested args."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _iter_strings(v)
    elif isinstance(obj, (list, tuple, set)):
        for v in obj:
            yield from _iter_strings(v)
    else:
        yield str(obj)


def _hostname(url):
    """Safely extract a lowercase hostname, or None if the URL looks suspicious."""
    try:
        parsed = urlparse(str(url).strip())
        if parsed.scheme not in ("http", "https"):
            return None
        if parsed.username or parsed.password:  # blocks api.good.com@evil.com tricks
            return None
        host = parsed.hostname
        return host.rstrip(".").lower() if host else None
    except ValueError:
        return None


def _condition_true(when, args):
    if not when:
        return True

    if "any_arg_matches" in when:
        pattern = re.compile(when["any_arg_matches"])
        return any(pattern.search(s) for s in _iter_strings(args))

    name = when["arg"]
    present = name in args
    value = args.get(name)

    if "domain_not_in" in when:
        if not present:
            return True  # fail closed: no URL given
        host = _hostname(value)
        allowed = {d.lower() for d in when["domain_not_in"]}
        return host is None or host not in allowed

    if "domain_in" in when:
        if not present:
            return False
        host = _hostname(value)
        allowed = {d.lower() for d in when["domain_in"]}
        return host is not None and host in allowed

    if not present:
        return False

    if "gt" in when or "lt" in when:
        try:
            number = float(value)
        except (TypeError, ValueError):
            return True  # non-numeric where a number is expected: treat as suspicious
        if "gt" in when:
            return number > when["gt"]
        return number < when["lt"]

    if "eq" in when:
        return value == when["eq"]

    if "matches" in when:
        return re.search(when["matches"], str(value)) is not None

    return False


def _validate_when(rule_id, when):
    if when is None:
        return
    if not isinstance(when, dict):
        raise PolicyError(f"Rule '{rule_id}': 'when' must be a mapping")
    if "any_arg_matches" in when:
        try:
            re.compile(when["any_arg_matches"])
        except re.error as e:
            raise PolicyError(f"Rule '{rule_id}': bad regex ({e})")
        return
    if "arg" not in when:
        raise PolicyError(f"Rule '{rule_id}': 'when' needs 'arg' or 'any_arg_matches'")
    operators = [k for k in when if k in KNOWN_OPERATORS]
    if len(operators) != 1:
        raise PolicyError(f"Rule '{rule_id}': 'when' needs exactly one operator from {sorted(KNOWN_OPERATORS)}")
    if "matches" in when:
        try:
            re.compile(when["matches"])
        except re.error as e:
            raise PolicyError(f"Rule '{rule_id}': bad regex ({e})")


# ---------- policy ----------

class Policy:
    def __init__(self, default: Verdict, rules: list[Rule]):
        self.default = default
        self.rules = rules

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise PolicyError("Policy must be a mapping")
        try:
            default = Verdict(data.get("default", "BLOCK"))
        except ValueError:
            raise PolicyError("Invalid 'default' verdict")

        rules, seen = [], set()
        for raw in data.get("rules") or []:
            try:
                rule_id, tool = raw["id"], raw["tool"]
                action = Verdict(raw["action"])
            except (KeyError, ValueError, TypeError):
                raise PolicyError(f"Invalid rule: {raw}")
            if rule_id in seen:
                raise PolicyError(f"Duplicate rule id: {rule_id}")
            seen.add(rule_id)
            _validate_when(rule_id, raw.get("when"))
            rules.append(Rule(rule_id, tool, action, raw.get("when"), raw.get("reason", "")))
        return cls(default, rules)

    @classmethod
    def load(cls, path):
        try:
            text = Path(path).read_text(encoding="utf-8")
            return cls.from_dict(yaml.safe_load(text))
        except (OSError, yaml.YAMLError) as e:
            raise PolicyError(f"Cannot load policy: {e}")

    def evaluate(self, call: ToolCall) -> Decision:
        matched = [
            r for r in self.rules
            if r.tool in ("*", call.tool) and _condition_true(r.when, call.args)
        ]
        if not matched:
            return Decision(self.default, "No rule matched; default policy applied", "default", [])

        worst = max(matched, key=lambda r: SEVERITY[r.action])
        return Decision(
            verdict=worst.action,
            reason=worst.reason or f"Matched rule {worst.id}",
            rule_id=worst.id,
            matched_rules=[r.id for r in matched],
        )

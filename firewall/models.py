from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"
    BLOCK = "BLOCK"


# Higher number = more dangerous. The most dangerous matching rule wins.
SEVERITY = {
    Verdict.ALLOW: 0,
    Verdict.NEEDS_APPROVAL: 1,
    Verdict.BLOCK: 2,
}


@dataclass
class ToolCall:
    tool: str
    args: dict
    agent_id: str = "demo-agent"
    session_id: str = "session-1"
    source: str = "agent"


@dataclass
class Decision:
    verdict: Verdict
    reason: str
    rule_id: str | None = None
    matched_rules: list[str] = field(default_factory=list)
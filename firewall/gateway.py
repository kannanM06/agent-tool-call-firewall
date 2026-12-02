import time

from tools.mock_tools import TOOLS

from .audit import AuditLogger
from .models import Decision, ToolCall, Verdict
from .policy import Policy, PolicyError


class Gateway:
    def __init__(self, policy_path="policies/default.yaml", db_path="audit.db",
                 approver=None, tools=None):
        self.audit = AuditLogger(db_path)
        self.tools = tools if tools is not None else TOOLS
        self.approver = approver  # function(call, decision) -> approver name, or None
        try:
            self.policy = Policy.load(policy_path)
            self.policy_error = None
        except PolicyError as e:
            self.policy = None  # fail closed: everything will be blocked
            self.policy_error = str(e)

    def call(self, tool, args, agent_id="demo-agent", session_id="session-1", source="agent"):
        call = ToolCall(tool, args, agent_id, session_id, source)

        # 1. Ask the rulebook (timed, so we can measure firewall overhead)
        start = time.perf_counter()
        try:
            if self.policy is None:
                decision = Decision(Verdict.BLOCK, f"Policy unavailable: {self.policy_error}", "fail-closed")
            else:
                decision = self.policy.evaluate(call)
        except Exception as e:
            decision = Decision(Verdict.BLOCK, f"Firewall error: {e}", "fail-closed")
        latency_ms = (time.perf_counter() - start) * 1000

        # 2. Decide if the tool may run
        approved_by = None
        if decision.verdict == Verdict.ALLOW:
            allowed = True
        elif decision.verdict == Verdict.NEEDS_APPROVAL and self.approver:
            approved_by = self.approver(call, decision)
            allowed = approved_by is not None
        else:
            allowed = False  # BLOCK, or approval needed but nobody approved

        # 3. Run the tool only if allowed
        executed, result = False, None
        if allowed:
            func = self.tools.get(tool)
            if func is None:
                result = {"error": f"unknown tool: {tool}"}
            else:
                try:
                    result = func(**args)
                    executed = True
                except Exception as e:
                    result = {"error": f"tool failed: {e}"}

        # 4. Always write to the audit log
        self.audit.log(call, decision, executed, latency_ms, approved_by)

        return {
            "verdict": decision.verdict.value,
            "reason": decision.reason,
            "executed": executed,
            "result": result,
        }
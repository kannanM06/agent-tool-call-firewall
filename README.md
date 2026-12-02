# Agent Tool-Call Firewall & Audit Logger

A security checkpoint that sits between an AI agent and its tools. The agent proposes an action, the firewall decides **ALLOW**, **BLOCK**, or **NEEDS_APPROVAL**, and every decision is saved to a local SQLite audit log.

## The problem

AI agents with real tools can be tricked by hidden instructions (prompt injection), can make destructive mistakes, and often leave no record of what they did. An agent cannot reliably police itself, so the check must happen outside the model.

## How it works

```
 Agent (scripted or LLM)
        |  proposes: send_webhook(url=..., payload=...)
        v
 +-------------------------------------------+
 | FIREWALL (firewall/gateway.py)            |
 |  1. Policy engine -> ALLOW / BLOCK /      |
 |     NEEDS_APPROVAL (rule id + reason)     |
 |  2. Human approval (if needed)            |
 |  3. Run the tool only if allowed          |
 |  4. Write an audit record (always)        |
 +-------------------------------------------+
        |                         |
        v                         v
   Mock tools              SQLite audit log
                                  |
                                  v
                       CLI / web viewer + metrics
```

**Key principle:** the agent never calls tools directly. Every call goes through `Gateway.call()`.

## Features

- YAML policy rules with a **default-deny** stance
- Three verdicts; the **most severe matching rule wins** (BLOCK > NEEDS_APPROVAL > ALLOW)
- Safe URL checking: parsed hostnames, not substring matching (blocks `@` tricks and lookalike domains)
- Sensitive-data detection in arguments, including nested values (password, token, secret, api key)
- **Fail closed:** a missing or invalid policy blocks everything
- Secrets are **redacted before being written** to the log
- Firewall overhead measured per decision (decision time only, not tool time)
- CLI viewer and web viewer with block rate, approval rate, average and p95 overhead

## Project structure

```
agentfirewall/
|-- firewall/    models.py, policy.py, gateway.py, audit.py
|-- tools/       mock_tools.py   (read_ticket, query_users, send_webhook, delete_record)
|-- agent/       demo_agent.py   (safe, risky, secret, exfiltration, injection scenarios)
|-- policies/    default.yaml
|-- viewer/      cli.py, app.py
|-- tests/       test_policy.py, test_gateway.py, test_bypass.py
|-- pytest.ini
```

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install pyyaml pytest rich flask
```

## Run

```bash
python -m agent.demo_agent      # run the demo scenarios (answer y/n when asked)
python -m viewer.cli            # table + metrics in the terminal
python -m viewer.app            # web viewer at http://127.0.0.1:5000
pytest -v                       # run all tests
```

## Example policy

```yaml
default: BLOCK

rules:
  - id: webhook-allowlist
    tool: send_webhook
    when:
      arg: url
      domain_not_in: ["api.mycompany.com", "hooks.slack.com"]
    action: BLOCK
    reason: "Webhook to non-allowlisted domain"

  - id: delete-needs-approval
    tool: delete_record
    action: NEEDS_APPROVAL
    reason: "Destructive operation"
```

## Demo scenarios

| Scenario | Result |
|---|---|
| Read a ticket, small user query, Slack webhook | ALLOW |
| Delete a record, query over 100 users | NEEDS_APPROVAL |
| `api_key` inside arguments | BLOCK (and redacted in log) |
| Webhook to an unknown domain, `@` trick, lookalike domain | BLOCK |
| **Prompt injection:** ticket tells the agent to send all users to an attacker | The agent is fooled, but the webhook is BLOCKED |

## Results

Add your screenshots here:

- Demo output (prompt-injection scenario)
- CLI audit table with BLOCK rows
- Web viewer with metrics

Tests: **28 passed**, including bypass attempts (URL tricks, nested secrets, huge or non-numeric limits).

## Limitations

- Rule-based only: it does not understand intent, so a policy that is too loose will allow bad actions.
- Tools are mocks; real deployments need real integrations.
- Approval is terminal-based, not a real approval workflow.
- The log is a local SQLite file with no tamper protection.
- The web viewer has no login, so run it locally only.

## Possible future work

- Rate limiting and per-agent policies
- Slack or email approval flow
- Tamper-evident (hash-chained) logs
- Connecting a real LLM agent
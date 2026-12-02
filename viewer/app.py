import sqlite3

from flask import Flask, render_template_string, request

DB_PATH = "audit.db"
app = Flask(__name__)

PAGE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Agent Firewall - Audit Log</title>
  <style>
    body { font-family: Segoe UI, Arial, sans-serif; margin: 0; background: #f4f6f8; color: #1f2933; }
    header { background: #1f2933; color: white; padding: 18px 28px; }
    header h1 { margin: 0; font-size: 22px; }
    header p { margin: 4px 0 0; color: #9aa5b1; font-size: 14px; }
    main { padding: 24px 28px; }
    .cards { display: flex; flex-wrap: wrap; gap: 14px; margin-bottom: 22px; }
    .card { background: white; border-radius: 8px; padding: 14px 18px; min-width: 130px;
            box-shadow: 0 1px 3px rgba(0,0,0,.12); }
    .card .label { font-size: 12px; color: #616e7c; text-transform: uppercase; }
    .card .value { font-size: 26px; font-weight: 600; margin-top: 4px; }
    .filters { margin-bottom: 14px; }
    .filters a { display: inline-block; padding: 6px 14px; margin-right: 6px; border-radius: 16px;
                 background: #e4e7eb; color: #1f2933; text-decoration: none; font-size: 14px; }
    .filters a.active { background: #1f2933; color: white; }
    table { width: 100%; border-collapse: collapse; background: white; border-radius: 8px;
            overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,.12); font-size: 14px; }
    th { background: #e4e7eb; text-align: left; padding: 10px 12px; }
    td { padding: 9px 12px; border-top: 1px solid #edf0f2; }
    .ALLOW { color: #0b7a3b; font-weight: 600; }
    .BLOCK { color: #c62828; font-weight: 600; }
    .NEEDS_APPROVAL { color: #b26a00; font-weight: 600; }
    code { font-size: 12px; }
    .empty { padding: 20px; color: #616e7c; }
  </style>
</head>
<body>
  <header>
    <h1>Agent Tool-Call Firewall</h1>
    <p>Audit log and metrics. Refresh the page to see new calls.</p>
  </header>
  <main>
    <div class="cards">
      {% for label, value in metrics %}
      <div class="card"><div class="label">{{ label }}</div><div class="value">{{ value }}</div></div>
      {% endfor %}
    </div>

    <div class="filters">
      {% for name in ["ALL", "ALLOW", "BLOCK", "NEEDS_APPROVAL"] %}
        <a href="/?verdict={{ name }}" class="{{ 'active' if name == current else '' }}">{{ name }}</a>
      {% endfor %}
    </div>

    {% if rows %}
    <table>
      <tr>
        <th>ID</th><th>Time (UTC)</th><th>Tool</th><th>Verdict</th><th>Rule</th>
        <th>Reason</th><th>Ran?</th><th>Overhead (ms)</th><th>Arguments (redacted)</th>
      </tr>
      {% for r in rows %}
      <tr>
        <td>{{ r["id"] }}</td>
        <td>{{ r["ts"][11:19] }}</td>
        <td>{{ r["tool"] }}</td>
        <td class="{{ r['verdict'] }}">{{ r["verdict"] }}</td>
        <td>{{ r["rule_id"] or "-" }}</td>
        <td>{{ r["reason"] }}</td>
        <td>{{ "yes" if r["executed"] else "no" }}</td>
        <td>{{ "%.3f"|format(r["latency_ms"]) }}</td>
        <td><code title="{{ r['args_redacted'] }}">{{ (r["args_redacted"] or "")[:70] }}</code></td>
      </tr>
      {% endfor %}
    </table>
    {% else %}
    <div class="empty">No records yet. Run <code>python -m agent.demo_agent</code> first.</div>
    {% endif %}
  </main>
</body>
</html>
"""


def load_rows():
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("SELECT * FROM tool_calls ORDER BY id DESC").fetchall()
    except sqlite3.Error:
        return []


def percentile(values, pct):
    if not values:
        return 0.0
    values = sorted(values)
    return values[min(len(values) - 1, int(round(pct / 100 * (len(values) - 1))))]


def build_metrics(rows):
    total = len(rows)
    if total == 0:
        return [("Total calls", 0)]
    blocked = sum(1 for r in rows if r["verdict"] == "BLOCK")
    approval = sum(1 for r in rows if r["verdict"] == "NEEDS_APPROVAL")
    allowed = sum(1 for r in rows if r["verdict"] == "ALLOW")
    latencies = [r["latency_ms"] for r in rows]
    return [
        ("Total calls", total),
        ("Allowed", allowed),
        ("Blocked", blocked),
        ("Needed approval", approval),
        ("Block rate", f"{blocked / total * 100:.1f}%"),
        ("Approval rate", f"{approval / total * 100:.1f}%"),
        ("Avg overhead", f"{sum(latencies) / total:.2f} ms"),
        ("p95 overhead", f"{percentile(latencies, 95):.2f} ms"),
    ]


@app.route("/")
def index():
    current = request.args.get("verdict", "ALL").upper()
    all_rows = load_rows()
    rows = all_rows if current == "ALL" else [r for r in all_rows if r["verdict"] == current]
    return render_template_string(PAGE, rows=rows, metrics=build_metrics(all_rows), current=current)


if __name__ == "__main__":
    # 127.0.0.1 = this computer only (the page has no login, so keep it local)
    app.run(host="127.0.0.1", port=5000, debug=False)
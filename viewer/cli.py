import sqlite3
import sys

from rich.console import Console
from rich.table import Table

DB_PATH = "audit.db"
console = Console()

COLORS = {"ALLOW": "green", "BLOCK": "red", "NEEDS_APPROVAL": "yellow"}


def get_rows(verdict_filter=None):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        sql = "SELECT * FROM tool_calls"
        params = ()
        if verdict_filter:
            sql += " WHERE verdict = ?"
            params = (verdict_filter,)
        return conn.execute(sql + " ORDER BY id", params).fetchall()


def show_table(rows):
    table = Table(title="Audit Log", show_lines=False)
    for col in ["ID", "Time (UTC)", "Tool", "Verdict", "Rule", "Ran?", "Overhead ms", "Args"]:
        table.add_column(col)

    for r in rows:
        color = COLORS.get(r["verdict"], "white")
        args = r["args_redacted"] or ""
        table.add_row(
            str(r["id"]),
            r["ts"][11:19],
            r["tool"],
            f"[{color}]{r['verdict']}[/{color}]",
            r["rule_id"] or "-",
            "yes" if r["executed"] else "no",
            f"{r['latency_ms']:.3f}",
            args[:45] + ("..." if len(args) > 45 else ""),
        )
    console.print(table)


def percentile(values, pct):
    if not values:
        return 0.0
    values = sorted(values)
    index = min(len(values) - 1, int(round(pct / 100 * (len(values) - 1))))
    return values[index]


def show_metrics(rows):
    total = len(rows)
    if total == 0:
        console.print("No data yet. Run the demo agent first.")
        return

    counts = {"ALLOW": 0, "BLOCK": 0, "NEEDS_APPROVAL": 0}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1

    latencies = [r["latency_ms"] for r in rows]
    approved = sum(1 for r in rows if r["approved_by"])
    executed = sum(1 for r in rows if r["executed"])

    metrics = Table(title="Metrics")
    metrics.add_column("Metric")
    metrics.add_column("Value", justify="right")
    metrics.add_row("Total calls", str(total))
    metrics.add_row("Allowed", str(counts["ALLOW"]))
    metrics.add_row("Blocked", str(counts["BLOCK"]))
    metrics.add_row("Needed approval", str(counts["NEEDS_APPROVAL"]))
    metrics.add_row("Block rate", f"{counts['BLOCK'] / total * 100:.1f}%")
    metrics.add_row("Approval rate", f"{counts['NEEDS_APPROVAL'] / total * 100:.1f}%")
    metrics.add_row("Approved by human", str(approved))
    metrics.add_row("Tools actually executed", str(executed))
    metrics.add_row("Avg overhead", f"{sum(latencies) / total:.3f} ms")
    metrics.add_row("p95 overhead", f"{percentile(latencies, 95):.3f} ms")
    console.print(metrics)

    rule_counts = {}
    for r in rows:
        if r["verdict"] != "ALLOW" and r["rule_id"]:
            rule_counts[r["rule_id"]] = rule_counts.get(r["rule_id"], 0) + 1
    if rule_counts:
        top = Table(title="Top triggered rules (non-ALLOW)")
        top.add_column("Rule")
        top.add_column("Count", justify="right")
        for rule, n in sorted(rule_counts.items(), key=lambda x: -x[1]):
            top.add_row(rule, str(n))
        console.print(top)


if __name__ == "__main__":
    # Usage:  python -m viewer.cli            (all rows)
    #         python -m viewer.cli BLOCK      (only blocked)
    verdict = sys.argv[1].upper() if len(sys.argv) > 1 else None
    rows = get_rows(verdict)
    show_table(rows)
    if verdict is None:
        show_metrics(rows)
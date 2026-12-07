"""Report generation: console, JSON and Markdown output for a ScanResult."""

import json
import os

from .checks import SEVERITY_ORDER


def severity_badge(severity):
    return {"Critical": "[CRITICAL]", "High": "[HIGH]", "Medium": "[MEDIUM]", "Low": "[LOW]"}.get(
        severity, f"[{severity}]"
    )


def render_console(result):
    """Human-readable console report. Returns the text (also printed by CLI)."""
    lines = []
    lines.append("=" * 68)
    lines.append(f"Cloud Security Misconfiguration Scan — {result.environment}")
    if result.description:
        lines.append(result.description)
    lines.append("=" * 68)
    rc = result.resource_counts
    lines.append(
        f"Resources scanned: {rc['total']} "
        f"({rc['buckets']} buckets, {rc['security_groups']} security groups "
        f"[{rc['security_group_rules']} rules], {rc['databases']} databases, "
        f"{rc['iam_users']} IAM users, {rc['iam_policies']} IAM policies)"
    )
    s = result.summary
    lines.append(
        f"Findings: {s['total']} total — "
        f"Critical {s['Critical']}, High {s['High']}, "
        f"Medium {s['Medium']}, Low {s['Low']}"
    )
    lines.append("")

    if not result.findings:
        lines.append("No misconfigurations found. All checks passed.")
    else:
        for i, f in enumerate(result.findings, 1):
            lines.append(f"{i}. {severity_badge(f.severity)} {f.title}")
            lines.append(f"   Check: {f.check_id}  |  Resource: {f.resource_type} '{f.resource_name}'")
            lines.append(f"   Framework: {f.framework}")
            lines.append(f"   {f.description}")
            lines.append(f"   Fix: {f.remediation}")
            lines.append("")

    lines.append("-" * 68)
    if result.passed:
        lines.append("Result: PASS — no Critical or High findings.")
    else:
        lines.append(
            f"Result: FAIL — {s['Critical']} Critical and {s['High']} High "
            "finding(s) need attention first."
        )
    lines.append("Note: synthetic lab data only — not a real cloud account.")
    return "\n".join(lines)


def render_json(result):
    """JSON report string (indent 2, sorted keys for stable diffs)."""
    return json.dumps(result.to_dict(), indent=2, sort_keys=True)


def render_markdown(result):
    """Markdown report string."""
    s = result.summary
    rc = result.resource_counts
    lines = []
    lines.append(f"# Cloud Security Misconfiguration Scan — {result.environment}")
    lines.append("")
    lines.append(
        "> Synthetic laboratory data only. This report comes from a local "
        "configuration file, not a real cloud account."
    )
    lines.append("")
    if result.description:
        lines.append(result.description)
        lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in ("Critical", "High", "Medium", "Low"):
        lines.append(f"| {sev} | {s[sev]} |")
    lines.append(f"| **Total** | **{s['total']}** |")
    lines.append("")
    lines.append(
        f"Resources scanned: {rc['total']} ({rc['buckets']} buckets, "
        f"{rc['security_groups']} security groups with {rc['security_group_rules']} rules, "
        f"{rc['databases']} databases, {rc['iam_users']} IAM users, "
        f"{rc['iam_policies']} IAM policies)."
    )
    lines.append("")
    if not result.findings:
        lines.append("No misconfigurations found. All checks passed.")
        return "\n".join(lines) + "\n"

    lines.append("## Findings")
    lines.append("")
    for i, f in enumerate(result.findings, 1):
        lines.append(f"### {i}. {f.title} — {f.severity}")
        lines.append("")
        lines.append(f"- **Check:** `{f.check_id}`")
        lines.append(f"- **Resource:** {f.resource_type} `{f.resource_name}`")
        lines.append(f"- **Framework:** {f.framework}")
        lines.append(f"- **Issue:** {f.description}")
        lines.append(f"- **Remediation:** {f.remediation}")
        lines.append("")

    lines.append("## Findings by check")
    lines.append("")
    lines.append("| Check | Count |")
    lines.append("|---|---|")
    for check_id, count in result.by_check.items():
        lines.append(f"| `{check_id}` | {count} |")
    lines.append("")
    lines.append(
        "## Verdict\n\n"
        + (
            "PASS — no Critical or High findings."
            if result.passed
            else f"FAIL — {s['Critical']} Critical and {s['High']} High "
            "finding(s) need attention first."
        )
    )
    return "\n".join(lines) + "\n"


def write_report(result, path, fmt):
    """Write a JSON or Markdown report to path. fmt is 'json' or 'md'."""
    text = render_json(result) if fmt == "json" else render_markdown(result)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path

#!/usr/bin/env python3
"""Convert OPA audit_results.json into a Markdown compliance evidence summary."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
from typing import Any


def get_commit_sha() -> str:
    """Resolve the policy commit SHA from CI env vars or local git."""
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if env_sha:
        return env_sha

    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def extract_violations(payload: Any) -> list[dict[str, Any]]:
    """Normalize OPA JSON output or direct violation lists into finding dicts."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]

    if not isinstance(payload, dict):
        return []

    # Standard `opa eval --format json` wrapper:
    # {"result": [{"expressions": [{"value": ...}]}]}
    if "result" in payload and isinstance(payload["result"], list):
        findings: list[dict[str, Any]] = []
        for res in payload["result"]:
            for expr in res.get("expressions", []):
                val = expr.get("value")
                if isinstance(val, list):
                    findings.extend(item for item in val if isinstance(item, dict))
                elif isinstance(val, dict):
                    # Handle map-style queries such as {"a8_28": [...], "a8_9": [...]}
                    for group in val.values():
                        if isinstance(group, list):
                            findings.extend(item for item in group if isinstance(item, dict))
        return findings

    # Direct violation dict or grouped dict fallback
    if "control_id" in payload or "rule_id" in payload:
        return [payload]

    grouped: list[dict[str, Any]] = []
    for val in payload.values():
        if isinstance(val, list):
            grouped.extend(item for item in val if isinstance(item, dict))
    return grouped


def load_findings(input_paths: list[Path]) -> list[dict[str, Any]]:
    """Load and merge violation records from one or more JSON result files."""
    all_findings: list[dict[str, Any]] = []
    for path in input_paths:
        if not path.exists():
            continue
        raw = path.read_text(encoding="utf-8").strip()
        if not raw:
            continue
        data = json.loads(raw)
        all_findings.extend(extract_violations(data))
    return all_findings


def escape_md(value: Any) -> str:
    """Escape pipe characters and newlines for safe Markdown table cells."""
    text = str(value if value is not None else "")
    return text.replace("|", "\\|").replace("\n", " ").strip()


def build_markdown(
    findings: list[dict[str, Any]],
    timestamp: str,
    commit_sha: str,
    controls_evaluated: list[str],
) -> str:
    """Render the Markdown evidence report."""
    short_sha = commit_sha[:12] if commit_sha != "unknown" else "unknown"
    status_label = "FAIL" if findings else "PASS"

    lines = [
        "# ISO 27001 Automated Compliance Evidence Summary",
        "",
        f"- **Overall Result:** `{status_label}` ({len(findings)} violation(s))",
        f"- **Timestamp (UTC):** `{timestamp}`",
        f"- **Policy Commit SHA:** `{commit_sha}` (`{short_sha}`)",
        "",
        "| Control | Rule | Resource | Result | Timestamp | Policy Commit SHA |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    if findings:
        for item in findings:
            control = escape_md(item.get("control_id", "N/A"))
            rule = escape_md(item.get("rule_id", "N/A"))
            resource = escape_md(item.get("resource", "N/A"))
            lines.append(
                f"| `{control}` | `{rule}` | `{resource}` | **FAIL** | `{timestamp}` | `{short_sha}` |"
            )
    else:
        for control in controls_evaluated:
            lines.append(
                f"| `{escape_md(control)}` | `all_rules` | `all_in_scope_resources` | **PASS** | `{timestamp}` | `{short_sha}` |"
            )

    if findings:
        lines.extend(["", "## Finding Details", ""])
        for item in findings:
            control = escape_md(item.get("control_id", "N/A"))
            rule = escape_md(item.get("rule_id", "N/A"))
            resource = escape_md(item.get("resource", "N/A"))
            severity = escape_md(item.get("severity", "unknown")).upper()
            message = escape_md(item.get("message", ""))
            lines.append(f"- **[{severity}] {control} (`{rule}`) — `{resource}`:** {message}")

    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a Markdown compliance evidence summary from OPA JSON output."
    )
    parser.add_argument(
        "--input",
        nargs="+",
        default=["audit_results.json"],
        help="Path(s) to OPA JSON result file(s) (default: audit_results.json).",
    )
    parser.add_argument(
        "--output",
        default="audit_summary.md",
        help="Output Markdown file path (default: audit_summary.md).",
    )
    parser.add_argument(
        "--controls",
        nargs="+",
        default=["A.5.3", "A.8.9", "A.8.28"],
        help="Controls to display as PASS when zero violations are found.",
    )
    args = parser.parse_args()

    input_paths = [Path(p) for p in args.input]
    output_path = Path(args.output)

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    commit_sha = get_commit_sha()
    findings = load_findings(input_paths)

    markdown = build_markdown(
        findings=findings,
        timestamp=timestamp,
        commit_sha=commit_sha,
        controls_evaluated=args.controls,
    )
    output_path.write_text(markdown, encoding="utf-8")
    print(f"Wrote Markdown audit summary ({len(findings)} violation(s)) to {output_path}")


if __name__ == "__main__":
    main()
"""Render the review as a Markdown report and a JSON report."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]


def _severity_counts(findings: list[dict]) -> dict:
    counts = {level: 0 for level in SEVERITIES}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return counts


def render_markdown(payload: dict) -> str:
    meta = payload["metadata"]
    summary = payload["summary"]
    findings = payload["findings"]
    suppressed = payload["suppressed"]
    lines: list[str] = []

    title = meta.get("pr_title") or f"Changes from {meta['base']} to {meta['head']}"
    lines.append(f"# Security review: {title}")
    lines.append("")
    lines.append(f"Generated {meta['generated_at']} by {meta['tool']} v{meta['version']}.")
    lines.append("")
    lines.append(f"- Repository: `{meta['repository']}`")
    lines.append(f"- Base: `{meta['base']}` ({meta['base_sha'][:12]})")
    lines.append(f"- Head: `{meta['head']}` ({meta['head_sha'][:12]})")
    if meta.get("pr_number"):
        lines.append(f"- Pull request: #{meta['pr_number']}")
    lines.append("")
    lines.append(
        "This review covers only the files and lines changed between base and head. "
        "It is a first pass for a human reviewer, not a replacement for one, and the "
        "agent has not modified any code."
    )
    lines.append("")

    counts = _severity_counts(findings)
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Findings |")
    lines.append("|---|---|")
    for level in SEVERITIES:
        lines.append(f"| {level} | {counts.get(level, 0)} |")
    lines.append(f"| **Total** | **{len(findings)}** |")
    lines.append("")
    confirmed = sum(1 for f in findings if f["validation"]["verdict"] == "confirmed")
    likely_fp = sum(1 for f in findings if f["validation"]["verdict"] == "likely_false_positive")
    lines.append(
        f"{len(findings)} finding(s) in this change: {confirmed} confirmed by code context, "
        f"{likely_fp} likely false positive, {len(suppressed)} suppressed by an approved "
        f"false-positive record, {summary['not_reported_outside_diff']} not reported because "
        f"they are outside the diff."
    )
    lines.append("")

    lines.append("## Scope")
    lines.append("")
    lines.append(f"- Files reviewed: {summary['files_reviewed']} ({', '.join(summary['files']) or 'none'})")
    lines.append(f"- Added lines reviewed: {summary['lines_added']}")
    lines.append(f"- Findings outside the diff and therefore not reported: {summary['not_reported_outside_diff']}")
    if summary.get("skipped_files"):
        lines.append("- Files in the diff that were not scanned: " + ", ".join(summary["skipped_files"]))
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not findings:
        lines.append("No findings on the changed lines.")
        lines.append("")
    for finding in findings:
        lines.append(
            f"### {finding['id']} {finding['title']} ({finding['severity']}, "
            f"{finding['confidence']} confidence)"
        )
        lines.append("")
        lines.append(f"- **File and lines:** `{finding['file']}:{finding['line']}`")
        lines.append(f"- **Security category / STRIDE:** {finding['category']} / {finding['stride']['category']}")
        lines.append(f"- **Why this STRIDE category:** {finding['stride']['reasoning']}")
        lines.append(f"- **Validation verdict:** {finding['validation']['verdict']} - {finding['validation']['notes']}")
        lines.append(f"- **Confidence basis:** {finding['confidence_reason']}")
        lines.append("- **Evidence:**")
        for item in finding["evidence"]:
            lines.append(f"  - {item}")
        lines.append(f"- **Potential impact:** {finding['impact']}")
        lines.append(f"- **Recommended remediation:** {finding['remediation']}")
        scanner_text = "; ".join(
            f"{ref['scanner']} `{ref['rule']}` ({ref['severity']}): {ref['message'][:160]}"
            for ref in finding["scanner_refs"]
        )
        lines.append(f"- **Scanner evidence:** {scanner_text}")
        lines.append(f"- **Human-review status:** {finding['review_status']}")
        lines.append(f"- **Fingerprint:** `{finding['fingerprint']}`")
        lines.append("")

    if suppressed:
        lines.append("## Suppressed by approved false-positive records")
        lines.append("")
        lines.append(
            "These matches were suppressed because a reviewer approved them as false positives. "
            "The record is scoped to this exact code line and file, and it expires."
        )
        lines.append("")
        lines.append("| Finding | File:line | Rule | Approved by | Approved at | Expires |")
        lines.append("|---|---|---|---|---|---|")
        for item in suppressed:
            record = item["record"]
            lines.append(
                f"| {item['title']} | `{item['file']}:{item['line']}` | {record.get('rule', '')} | "
                f"{record.get('approved_by', '')} | {record.get('approved_at', '')} | "
                f"{record.get('expires', 'none')} |"
            )
        lines.append("")

    coverage = payload["scanners"]
    lines.append("## What was and was not scanned")
    lines.append("")
    lines.append("| Scanner | Status | Raw findings | Note |")
    lines.append("|---|---|---|---|")
    for scanner in coverage:
        note = (scanner["note"] or "").replace("|", "/")[:200]
        lines.append(f"| {scanner['scanner']} | {scanner['status']} | {scanner['findings']} | {note} |")
    lines.append("")
    not_scanned = payload["not_scanned"]
    if not_scanned:
        pass
    else:
        lines.append("Every requested scanner ran and nothing in the diff was skipped.")
        lines.append("")
    if not_scanned:
        lines.append("Not scanned:")
        lines.append("")
        for item in not_scanned:
            lines.append(f"- {item}")
        lines.append("")

    out_of_scope = payload["out_of_scope"]
    if out_of_scope["items"]:
        lines.append("## Findings outside this PR's diff")
        lines.append("")
        lines.append(
            "The scanners also reported these lines, which this PR does not change. They are "
            "listed so the reviewer knows the diff view is narrow, not to widen the review."
        )
        lines.append("")
        for item in out_of_scope["items"][:15]:
            lines.append(f"- {item['scanner']} `{item['rule']}` at `{item['file']}:{item['line']}`")
        if len(out_of_scope["items"]) > 15:
            lines.append(f"- ... and {len(out_of_scope['items']) - 15} more")
        lines.append("")

    lines.append("## Human review")
    lines.append("")
    lines.append("This agent does not change, commit or merge code. A reviewer is required to:")
    lines.append("")
    lines.append("1. Read each finding and confirm or reject the validation verdict.")
    lines.append("2. Fix confirmed issues in a normal pull request, with the regression tests for the fix.")
    lines.append("3. Record rejected findings with the agent's `--record-false-positive` option, which needs the reviewer's name and a reason.")
    lines.append("4. Sign off below.")
    lines.append("")
    lines.append("| Reviewer | Date | Decision | Notes |")
    lines.append("|---|---|---|---|")
    lines.append("|  |  |  |  |")
    lines.append("")
    lines.append("## Reproduce this review")
    lines.append("")
    lines.append("```bash")
    lines.append(f"python -m security_agent.cli --repo . --base {meta['base']} --head {meta['head']}")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def write_reports(payload: dict, out_dir: str) -> tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    slug = payload["metadata"].get("slug") or "review"
    base_path = os.path.join(out_dir, f"security-review-{stamp}-{slug}")
    markdown_path = base_path + ".md"
    json_path = base_path + ".json"

    with open(markdown_path, "w", encoding="utf-8") as handle:
        handle.write(render_markdown(payload))
    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=False)
        handle.write("\n")
    return markdown_path, json_path

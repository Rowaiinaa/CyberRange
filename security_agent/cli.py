"""Command line entry point for the CyberRange Security Review Agent.

    python -m security_agent.cli --base origin/main --head HEAD

The agent reads the diff, runs the scanners on the changed files, validates
what they report, writes Markdown and JSON reports, and exits. It never edits
the repository.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from datetime import date, datetime, timezone

from . import __version__, analysis, changes as changes_mod, report, scanners

DEFAULT_FP_FILE = os.path.join(os.path.dirname(__file__), "false_positives.yml")
DEFAULT_RULES = os.path.join(os.path.dirname(__file__), "rules", "semgrep.yml")
NEAR_DIFF_WINDOW = 2


def _load_false_positives(path: str) -> tuple[list[dict], str]:
    if not os.path.exists(path):
        return [], f"no false-positive file at {path}"
    try:
        import yaml  # imported lazily so the rest of the agent runs without it
    except ImportError:
        return [], "PyYAML is not installed, so false-positive records were not applied"
    try:
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
    except Exception as exc:  # noqa: BLE001 - a broken file must not stop the review
        return [], f"false-positive file could not be parsed: {exc}"
    records = data.get("records") or []
    if not isinstance(records, list):
        return [], "false-positive file has no records list"
    return records, f"{len(records)} record(s) loaded from {os.path.basename(path)}"


def _dedupe(findings: list[dict]) -> list[dict]:
    """Drop repeats of the same rule on the same line (taint rules can match twice)."""
    unique: dict[tuple, dict] = {}
    for finding in findings:
        key = (finding["scanner"], finding["rule"], finding["file"], finding["line"])
        unique.setdefault(key, finding)
    return list(unique.values())


def _within_diff(line: int, end_line: int, added: set[int], window: int = NEAR_DIFF_WINDOW) -> bool:
    """A finding belongs to the PR when it sits on, or next to, an added line.

    The window exists because scanners point at the assignment above the sink
    (bandit reports the SQL string, semgrep reports the execute call). It is
    zero for dependency findings, which are pinned to an exact requirements line.
    """
    if not added:
        return False
    for candidate in range(line - window, end_line + window + 1):
        if candidate in added:
            return True
    return False


def _build_finding(group: dict, context, index: int, verdict: dict, severity: str, confidence: str,
                   confidence_reason: str, fp_hash: str) -> dict:
    spec = analysis.CATEGORIES[group["category"]]
    first = group["refs"][0]
    title = spec["title"]
    if group["category"] == "vulnerable-dependency":
        advisories = sorted({ref["rule"] for ref in group["refs"]})
        title = (
            f"Vulnerable dependency: {first.get('package')} {first.get('installed_version')} "
            f"({len(advisories)} advisor{'y' if len(advisories) == 1 else 'ies'})"
        )
    elif group["category"] == "informational":
        title = (first.get("message") or title).strip().rstrip(".")[:110]
    else:
        function = verdict.get("function") or "module scope"
        title = f"{title} in {function}"
    refs = []
    seen_refs = set()
    for ref in group["refs"]:
        key = (ref["scanner"], ref["rule"])
        if key in seen_refs:
            continue
        seen_refs.add(key)
        refs.append(ref)

    review_status = "Needs human review"
    if verdict["verdict"] == "informational":
        review_status = "No action required (informational)"
    elif verdict["verdict"] == "likely_false_positive":
        review_status = "Needs human review (agent thinks this is a false positive)"

    stride_reasoning = spec["stride_reasoning"]
    if group["category"] == "vulnerable-dependency":
        stride_reasoning = (
            f"{first.get('package')} {first.get('installed_version')} is pinned in "
            f"{group['file']}, and the advisory range covers that version. {stride_reasoning}"
        )

    return {
        "id": f"CR-{index:03d}",
        "title": title,
        "file": group["file"],
        "line": group["line"],
        "end_line": group["end_line"],
        "severity": severity,
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "category": spec["title"],
        "cwe": spec["cwe"] or first.get("cwe", ""),
        "stride": {"category": spec["stride"], "reasoning": stride_reasoning},
        "validation": {
            "verdict": verdict["verdict"],
            "notes": verdict["notes"],
            "function": verdict.get("function"),
            "sources": verdict.get("sources", []),
        },
        "evidence": verdict["evidence"],
        "impact": spec["impact"],
        "remediation": spec["remediation"],
        "scanner_refs": [
            {
                "scanner": ref["scanner"],
                "rule": ref["rule"],
                "message": ref["message"],
                "severity": ref.get("severity_raw", ""),
            }
            for ref in refs
        ],
        "review_status": review_status,
        "fingerprint": fp_hash,
    }


def _record_false_positive(args) -> int:
    records_path = args.fp_file or DEFAULT_FP_FILE
    latest = None
    if os.path.isdir(args.out_dir):
        candidates = sorted(
            (os.path.join(args.out_dir, name) for name in os.listdir(args.out_dir) if name.endswith(".json")),
            key=os.path.getmtime,
        )
        latest = candidates[-1] if candidates else None
    if not latest:
        print("No previous JSON report found; run a review before recording a false positive.")
        return 2

    with open(latest, encoding="utf-8") as handle:
        payload = json.load(handle)
    match = next(
        (item for item in payload.get("findings", []) if item["fingerprint"] == args.record_false_positive),
        None,
    )
    if match is None:
        print(f"Fingerprint {args.record_false_positive} is not in {latest}.")
        return 2

    try:
        import yaml
    except ImportError:
        print("PyYAML is required to record false positives: pip install pyyaml")
        return 2

    if os.path.exists(records_path):
        with open(records_path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
    else:
        data = {}
    records = data.setdefault("records", [])
    records.append(
        {
            "fingerprint": match["fingerprint"],
            "rule": match["scanner_refs"][0]["rule"],
            "file": match["file"],
            "snippet": match["evidence"][0] if match["evidence"] else "",
            "reason": args.reason,
            "approved_by": args.approved_by,
            "approved_at": date.today().isoformat(),
            "expires": args.expires,
            "scope": f"exact code line in {match['file']} only",
        }
    )
    with open(records_path, "w", encoding="utf-8") as handle:
        yaml.safe_dump(data, handle, sort_keys=False)
    print(f"Recorded false positive {match['fingerprint']} approved by {args.approved_by} in {records_path}")
    return 0


def build_payload(args) -> dict:
    repo = os.path.abspath(args.repo)
    base = args.base or os.environ.get("GITHUB_BASE_SHA") or "HEAD~1"
    head = args.head or os.environ.get("GITHUB_SHA") or "HEAD"

    change_set = changes_mod.collect(repo, base, head)
    python_paths = [path for path in change_set.paths() if path.endswith(".py")]

    # Scan the files exactly as they exist at the head ref. A local run may have
    # the working tree on another branch, and uncommitted edits must never end
    # up in a review of a commit.
    scan_root = tempfile.mkdtemp(prefix="security-review-")
    try:
        for path in [*change_set.paths(), "requirements.txt"]:
            if path in change_set.files and change_set.files[path].binary:
                continue
            try:
                content = changes_mod.read_at(repo, head, path)
            except changes_mod.ChangeError:
                continue
            destination = os.path.join(scan_root, path)
            os.makedirs(os.path.dirname(destination), exist_ok=True) if os.path.dirname(destination) else None
            with open(destination, "w", encoding="utf-8") as handle:
                handle.write(content)

        results = [
            scanners.run_bandit(scan_root, python_paths),
            scanners.run_semgrep(scan_root, python_paths, args.semgrep_config or DEFAULT_RULES),
            scanners.run_pip_audit(scan_root),
        ]
    finally:
        shutil.rmtree(scan_root, ignore_errors=True)

    raw_findings = _dedupe([finding for result in results for finding in result.findings])

    in_diff: list[dict] = []
    outside: list[dict] = []
    for finding in raw_findings:
        change = change_set.files.get(finding["file"])
        if change is None:
            outside.append(finding)
            continue
        window = 0 if finding["scanner"] == "pip-audit" else NEAR_DIFF_WINDOW
        if _within_diff(finding["line"], finding["end_line"], change.added, window):
            in_diff.append(finding)
        else:
            outside.append(finding)

    contexts = {}
    for path in {finding["file"] for finding in in_diff}:
        try:
            contexts[path] = analysis.FileContext(path, changes_mod.read_at(repo, head, path))
        except changes_mod.ChangeError:
            contexts[path] = None

    records, fp_note = _load_false_positives(args.fp_file or DEFAULT_FP_FILE)
    today = date.today().isoformat()

    findings: list[dict] = []
    suppressed: list[dict] = []
    for group in analysis.correlate(in_diff):
        context = contexts.get(group["file"])
        verdict = analysis.validate(group, context)
        severity, confidence, confidence_reason = analysis.score(group, verdict)
        fp_hash = analysis.fingerprint(group, context)
        record = next(
            (r for r in records if analysis.matches_false_positive(r, group, fp_hash, today)),
            None,
        )
        if record is not None:
            suppressed.append(
                {
                    "title": analysis.CATEGORIES[group["category"]]["title"],
                    "file": group["file"],
                    "line": group["line"],
                    "fingerprint": fp_hash,
                    "record": record,
                }
            )
            continue
        findings.append(
            _build_finding(group, context, len(findings) + 1, verdict, severity, confidence,
                           confidence_reason, fp_hash)
        )

    findings.sort(key=lambda f: (analysis.SEVERITY_ORDER.index(f["severity"]) * -1, f["file"], f["line"]))
    for number, finding in enumerate(findings, start=1):
        finding["id"] = f"CR-{number:03d}"

    not_scanned = []
    for item in change_set.not_scanned():
        not_scanned.append(f"{item['path']}: {item['reason']}")
    for result in results:
        if result.status in ("unavailable", "error"):
            not_scanned.append(f"{result.scanner}: {result.note}")
        elif result.status == "skipped":
            not_scanned.append(f"{result.scanner}: {result.note}")
    if not python_paths:
        not_scanned.append("no changed Python files, so bandit and semgrep had nothing to scan")

    remote = changes_mod.remote_url(repo)
    slug = f"pr{args.pr_number}" if args.pr_number else "local"
    payload = {
        "metadata": {
            "tool": "CyberRange Security Review Agent",
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "repository": remote or repo,
            "repository_path": repo,
            "base": base,
            "head": head,
            "base_sha": change_set.resolved_base,
            "head_sha": change_set.resolved_head,
            "pr_number": args.pr_number,
            "pr_title": args.pr_title,
            "slug": slug,
            "semgrep_config": args.semgrep_config or DEFAULT_RULES,
        },
        "summary": {
            "files_reviewed": len(python_paths),
            "files": python_paths,
            "lines_added": change_set.total_added(),
            "findings": len(findings),
            "by_severity": report._severity_counts(findings),
            "suppressed": len(suppressed),
            "not_reported_outside_diff": len(outside),
            "skipped_files": [item["path"] for item in change_set.not_scanned()],
        },
        "scanners": [result.as_dict() for result in results],
        "false_positive_records": {"file": args.fp_file or DEFAULT_FP_FILE, "note": fp_note},
        "findings": findings,
        "suppressed": suppressed,
        "out_of_scope": {
            "count": len(outside),
            "items": [
                {
                    "scanner": item["scanner"],
                    "rule": item["rule"],
                    "file": item["file"],
                    "line": item["line"],
                }
                for item in outside
            ],
        },
        "not_scanned": not_scanned,
        "human_review": {"required": True, "status": "pending", "reviewer": None, "reviewed_at": None},
    }
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m security_agent.cli",
        description="Review the security of the lines a pull request changes. Read-only.",
    )
    parser.add_argument("--repo", default=".", help="path to the git checkout (default: .)")
    parser.add_argument("--base", help="base ref or SHA (default: $GITHUB_BASE_SHA or HEAD~1)")
    parser.add_argument("--head", help="head ref or SHA (default: $GITHUB_SHA or HEAD)")
    parser.add_argument("--out-dir", default="security_reports", help="where reports are written")
    parser.add_argument("--semgrep-config", default=None, help="semgrep config or ruleset path")
    parser.add_argument("--fp-file", default=None, help="false-positive record file")
    parser.add_argument("--pr-number", default=None, help="pull request number, for the report header")
    parser.add_argument("--pr-title", default=None, help="pull request title, for the report header")
    parser.add_argument(
        "--fail-on",
        default="none",
        choices=["none", "critical", "high", "medium", "low"],
        help="exit non-zero when a finding at or above this severity exists (default: none)",
    )
    parser.add_argument(
        "--record-false-positive",
        metavar="FINGERPRINT",
        help="record a reviewer-approved false positive from the latest report",
    )
    parser.add_argument("--approved-by", help="reviewer name for --record-false-positive")
    parser.add_argument("--reason", help="why the finding is a false positive")
    parser.add_argument("--expires", default=None, help="expiry date for the record, YYYY-MM-DD")

    args = parser.parse_args(argv)

    if args.record_false_positive:
        if not args.approved_by or not args.reason:
            parser.error("--record-false-positive needs --approved-by and --reason")
        return _record_false_positive(args)

    try:
        payload = build_payload(args)
    except changes_mod.ChangeError as exc:
        print(f"Review could not run: {exc}")
        return 2

    markdown_path, json_path = report.write_reports(payload, args.out_dir)

    counts = payload["summary"]["by_severity"]
    print(f"Reviewed {payload['summary']['files_reviewed']} file(s), "
          f"{payload['summary']['lines_added']} added line(s).")
    print("Findings: " + ", ".join(f"{level}={counts.get(level, 0)}" for level in report.SEVERITIES))
    print(f"Suppressed by approved false positives: {payload['summary']['suppressed']}")
    print(f"Outside the diff (not reported): {payload['summary']['not_reported_outside_diff']}")
    for scanner in payload["scanners"]:
        print(f"  {scanner['scanner']}: {scanner['status']} ({scanner['findings']} raw finding(s))"
              + (f" - {scanner['note']}" if scanner["note"] else ""))
    print(f"Markdown report: {markdown_path}")
    print(f"JSON report: {json_path}")

    if args.fail_on != "none":
        threshold = analysis.SEVERITY_ORDER.index(args.fail_on.capitalize())
        worst = max(
            (analysis.SEVERITY_ORDER.index(f["severity"]) for f in payload["findings"]),
            default=-1,
        )
        if worst >= threshold:
            print(f"A finding at or above {args.fail_on} was reported.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

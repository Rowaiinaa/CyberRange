"""Run the security scanners and turn their output into one raw finding shape.

Every scanner is optional. If a tool is missing, crashes or times out, the
result records that fact instead of failing the review, so the report can say
what was and was not scanned.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field

DEFAULT_TIMEOUT = 900


@dataclass
class ScannerResult:
    scanner: str
    status: str = "ok"  # ok | unavailable | error | skipped
    findings: list[dict] = field(default_factory=list)
    note: str = ""
    command: str = ""
    stderr: str = ""
    duration_s: float = 0.0

    def as_dict(self) -> dict:
        return {
            "scanner": self.scanner,
            "status": self.status,
            "note": self.note,
            "command": self.command,
            "duration_s": round(self.duration_s, 2),
            "findings": len(self.findings),
            "stderr_excerpt": self.stderr[:800],
        }


def _execute(command: list[str], cwd: str, timeout: int) -> tuple[int | None, str, str, float, str]:
    started = time.time()
    try:
        completed = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return (
            completed.returncode,
            completed.stdout,
            completed.stderr,
            time.time() - started,
            " ".join(command),
        )
    except FileNotFoundError:
        return None, "", f"{command[0]} is not installed", time.time() - started, " ".join(command)
    except subprocess.TimeoutExpired:
        return None, "", f"timed out after {timeout}s", time.time() - started, " ".join(command)


def _missing_tool(stderr: str) -> bool:
    lowered = (stderr or "").lower()
    return "no module named" in lowered or "not installed" in lowered or "command not found" in lowered


def _load_json(payload: str) -> dict | list | None:
    try:
        return json.loads(payload)
    except (json.JSONDecodeError, TypeError):
        return None


def run_bandit(repo: str, paths: list[str], timeout: int = DEFAULT_TIMEOUT) -> ScannerResult:
    result = ScannerResult(scanner="bandit")
    if not paths:
        result.status = "skipped"
        result.note = "no changed Python files to scan"
        return result

    command = [sys.executable, "-m", "bandit", "-f", "json", "-q", *paths]
    code, stdout, stderr, duration, command_text = _execute(command, repo, timeout)
    result.duration_s = duration
    result.command = command_text
    result.stderr = stderr

    if code is None:
        result.status = "unavailable" if _missing_tool(stderr) else "error"
        result.note = stderr
        return result

    data = _load_json(stdout)
    if data is None:
        if _missing_tool(stderr):
            result.status = "unavailable"
            result.note = stderr.strip()[:300]
            return result
        result.status = "error"
        result.note = "bandit did not return JSON" + (f": {stderr.strip()[:300]}" if stderr.strip() else "")
        return result

    for item in data.get("results", []):
        line_range = item.get("line_range") or [item.get("line_number", 0)]
        cwe = (item.get("issue_cwe") or {}).get("id")
        result.findings.append(
            {
                "scanner": "bandit",
                "rule": item.get("test_id", ""),
                "title": item.get("test_name", ""),
                "file": item.get("filename", "").lstrip("./"),
                "line": int(item.get("line_number") or 0),
                "end_line": int(max(line_range) if line_range else item.get("line_number") or 0),
                "message": item.get("issue_text", ""),
                "severity_raw": item.get("issue_severity", ""),
                "confidence_raw": item.get("issue_confidence", ""),
                "cwe": f"CWE-{cwe}" if cwe else "",
                "reference": item.get("more_info", ""),
                "code": (item.get("code") or "").strip(),
            }
        )
    if data.get("errors"):
        result.note = f"{len(data['errors'])} file(s) could not be parsed by bandit"
    return result


def run_semgrep(repo: str, paths: list[str], config: str, timeout: int = DEFAULT_TIMEOUT) -> ScannerResult:
    result = ScannerResult(scanner="semgrep")
    if not paths:
        result.status = "skipped"
        result.note = "no changed Python files to scan"
        return result

    semgrep_bin = shutil.which("semgrep") or (
        os.path.join(os.path.dirname(sys.executable), "semgrep")
        if os.path.exists(os.path.join(os.path.dirname(sys.executable), "semgrep"))
        else None
    )
    launcher = [semgrep_bin] if semgrep_bin else [sys.executable, "-m", "semgrep"]
    command = [
        *launcher,
        "--config",
        config,
        "--json",
        "--metrics=off",
        "--quiet",
        "--no-git-ignore",
        *paths,
    ]
    code, stdout, stderr, duration, command_text = _execute(command, repo, timeout)
    result.duration_s = duration
    result.command = command_text
    result.stderr = stderr

    if code is None:
        result.status = "unavailable" if _missing_tool(stderr) else "error"
        result.note = stderr
        return result

    data = _load_json(stdout)
    if data is None:
        if _missing_tool(stderr):
            result.status = "unavailable"
            result.note = stderr.strip()[:300]
            return result
        result.status = "error"
        result.note = "semgrep did not return JSON" + (f": {stderr.strip()[:300]}" if stderr.strip() else "")
        return result

    for item in data.get("results", []):
        extra = item.get("extra", {}) or {}
        metadata = extra.get("metadata", {}) or {}
        cwes = metadata.get("cwe") or []
        result.findings.append(
            {
                "scanner": "semgrep",
                "rule": item.get("check_id", ""),
                "title": metadata.get("category", item.get("check_id", "")),
                "file": (item.get("path") or "").lstrip("./"),
                "line": int((item.get("start") or {}).get("line") or 0),
                "end_line": int((item.get("end") or {}).get("line") or 0),
                "message": extra.get("message", ""),
                "severity_raw": extra.get("severity", ""),
                "confidence_raw": "",
                "cwe": (cwes[0].split(":")[0] if cwes else ""),
                "category_hint": metadata.get("category", ""),
                "reference": metadata.get("source", ""),
                "code": (extra.get("lines") or "").strip(),
            }
        )
    errors = data.get("errors") or []
    if errors:
        result.note = f"{len(errors)} semgrep error(s): " + "; ".join(
            str(err.get("message", ""))[:120] for err in errors[:3]
        )
    return result


def _requirements_line(repo: str, package: str) -> int:
    try:
        with open(f"{repo}/requirements.txt", encoding="utf-8") as handle:
            for number, line in enumerate(handle, start=1):
                if line.strip().lower().startswith(package.lower()):
                    return number
    except OSError:
        pass
    return 1


def run_pip_audit(repo: str, requirements: str = "requirements.txt", timeout: int = 300) -> ScannerResult:
    result = ScannerResult(scanner="pip-audit")
    try:
        with open(f"{repo}/{requirements}", encoding="utf-8") as handle:
            if not handle.read().strip():
                result.status = "skipped"
                result.note = f"{requirements} is empty"
                return result
    except OSError:
        result.status = "skipped"
        result.note = f"{requirements} not found"
        return result

    command = [
        sys.executable,
        "-m",
        "pip_audit",
        "-r",
        requirements,
        "-f",
        "json",
        "--progress-spinner",
        "off",
    ]
    code, stdout, stderr, duration, command_text = _execute(command, repo, timeout)
    result.duration_s = duration
    result.command = command_text
    result.stderr = stderr

    if code is None:
        result.status = "unavailable" if _missing_tool(stderr) else "error"
        result.note = stderr
        return result

    data = _load_json(stdout)
    if data is None:
        if _missing_tool(stderr):
            result.status = "unavailable"
            result.note = stderr.strip()[:300]
            return result
        result.status = "error"
        result.note = (
            "pip-audit did not return JSON (it needs network access to the advisory "
            "database)" + (f": {stderr.strip()[:300]}" if stderr.strip() else "")
        )
        return result

    dependencies = data.get("dependencies", []) if isinstance(data, dict) else data
    for dependency in dependencies or []:
        name = dependency.get("name", "")
        version = dependency.get("version", "")
        for vuln in dependency.get("vulns", []) or []:
            description = (vuln.get("description") or "").strip()
            result.findings.append(
                {
                    "scanner": "pip-audit",
                    "rule": vuln.get("id", "advisory"),
                    "title": f"Vulnerable dependency: {name} {version}",
                    "file": requirements,
                    "line": _requirements_line(repo, name),
                    "end_line": _requirements_line(repo, name),
                    "message": description[:600] or f"Known advisory {vuln.get('id')} affects {name} {version}",
                    "severity_raw": "UNKNOWN",
                    "confidence_raw": "HIGH",
                    "cwe": "",
                    "package": name,
                    "installed_version": version,
                    "fix_versions": vuln.get("fix_versions") or [],
                    "aliases": vuln.get("aliases") or [],
                    "reference": f"https://osv.dev/vulnerability/{vuln.get('id', '')}",
                    "code": f"{name}=={version}",
                }
            )
    return result


def tools_available() -> dict:
    """Report which scanner entry points exist in this interpreter."""
    available = {}
    for module in ("bandit", "semgrep", "pip_audit"):
        found = subprocess.run(
            [sys.executable, "-c", f"import {module}"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        available[module] = found.returncode == 0
    available["git"] = shutil.which("git") is not None
    return available

"""Normalise, correlate, validate and explain the scanner output.

Pipeline per review:
  raw scanner findings -> canonical categories -> correlation groups ->
  contextual validation -> STRIDE mapping -> severity/confidence -> fingerprint
"""

from __future__ import annotations

import ast
import hashlib
import re

# --------------------------------------------------------------------------- #
# Category knowledge: STRIDE mapping, impact, remediation, base severity
# --------------------------------------------------------------------------- #

CATEGORIES = {
    "sql-injection": {
        "title": "SQL injection",
        "cwe": "CWE-89",
        "severity": "High",
        "stride": "Tampering",
        "stride_reasoning": (
            "The SQL text is assembled from request data instead of being passed as a bound "
            "parameter, so the attacker controls part of the statement the database executes. "
            "That lets them change rows in the database (Tampering) and read rows they were "
            "never meant to see (Information Disclosure, recorded as a secondary impact)."
        ),
        "impact": (
            "An authenticated player can change the WHERE clause of the query to return other "
            "teams' rows, or stack further statements depending on the driver. Against the "
            "login query the same flaw allows authentication as another user."
        ),
        "remediation": (
            "Pass the value as a bound parameter and keep the SQL text constant, for example "
            "db().execute(\"SELECT ... WHERE team_id = ?\", (team_id,)). Never use %, f-strings, "
            ".format() or concatenation to build a query."
        ),
    },
    "command-injection": {
        "title": "OS command injection",
        "cwe": "CWE-78",
        "severity": "Critical",
        "stride": "Elevation of Privilege",
        "stride_reasoning": (
            "The process is started through a shell and part of the command comes from the "
            "request, so the attacker can append their own shell syntax. Code that runs with "
            "the web server's operating system rights is a direct step from a web request to "
            "the host, which is Elevation of Privilege."
        ),
        "impact": (
            "Remote command execution as the account running the Flask process: reading files, "
            "credentials and the SQLite database, or pivoting to the rest of the host."
        ),
        "remediation": (
            "Do not use shell=True. Pass an argument list and validate the input against an "
            "allowlist, for example subprocess.run([\"uptime\"], check=True)."
        ),
    },
    "path-traversal": {
        "title": "Path traversal in file handling",
        "cwe": "CWE-22",
        "severity": "Medium",
        "stride": "Information Disclosure",
        "stride_reasoning": (
            "A request-controlled name is joined onto a server directory without normalisation, "
            "so the path can leave that directory. The effect is reading files the user should "
            "not reach, which is Information Disclosure."
        ),
        "impact": (
            "A player can download files outside the uploads directory, for example the SQLite "
            "database that holds every flag hash and password hash."
        ),
        "remediation": (
            "Resolve the path, confirm it stays inside the upload directory, and only then send "
            "it; reject anything else with 404. os.path.basename alone is not enough on its own "
            "if nested directories are allowed."
        ),
    },
    "debug-mode": {
        "title": "Application debug mode enabled",
        "cwe": "CWE-489",
        "severity": "Medium",
        "stride": "Information Disclosure",
        "stride_reasoning": (
            "With the Werkzeug debugger active, any unhandled exception returns a traceback page "
            "with an interactive console. That leaks source, configuration and stack contents "
            "and can turn into code execution, so the primary category is Information Disclosure."
        ),
        "impact": (
            "Anyone who triggers an error sees source code, configuration values and the "
            "interactive debugger, which in the worst case runs code on the server."
        ),
        "remediation": "Run the application with debug=False and set the mode from an environment variable.",
    },
    "hardcoded-credential": {
        "title": "Hardcoded secret in source",
        "cwe": "CWE-798",
        "severity": "High",
        "stride": "Spoofing",
        "stride_reasoning": (
            "A secret that lives in the repository is known to everyone with read access to the "
            "code. If it signs sessions, the attacker can mint a valid session for another user, "
            "which is Spoofing of that user's identity."
        ),
        "impact": (
            "Anyone with the source can forge a session cookie or reuse the credential, which "
            "defeats authentication for every account."
        ),
        "remediation": (
            "Load the secret from the environment or a secret store at start up and fail closed "
            "when it is missing. Rotate the exposed value."
        ),
    },
    "xss": {
        "title": "Cross-site scripting",
        "cwe": "CWE-79",
        "severity": "Medium",
        "stride": "Tampering",
        "stride_reasoning": (
            "Request data reaches the HTML response without escaping, so the attacker controls "
            "markup that other users' browsers execute. The script runs in the victim's session, "
            "which lets the attacker change what the victim sees and does (Tampering) and act as "
            "them (Spoofing)."
        ),
        "impact": "A stored payload runs in every viewer's session and can submit requests as them.",
        "remediation": (
            "Escape values with Jinja autoescaping ({{ value }}) and remove |safe from any "
            "template that renders user-supplied text."
        ),
    },
    "csrf": {
        "title": "Missing anti-CSRF protection",
        "cwe": "CWE-352",
        "severity": "Medium",
        "stride": "Spoofing",
        "stride_reasoning": (
            "State-changing forms accept requests without a token that proves the request came "
            "from the application's own page, so a hostile page can make the victim's browser "
            "perform the action. The action is performed as the victim, which is Spoofing."
        ),
        "impact": "An attacker can make a logged-in user change their email, join a team or submit flags.",
        "remediation": "Add a per-session CSRF token to every state-changing form and verify it server-side.",
    },
    "weak-crypto": {
        "title": "Weak cryptography",
        "cwe": "CWE-327",
        "severity": "Medium",
        "stride": "Information Disclosure",
        "stride_reasoning": (
            "A broken or weak algorithm protects data that should stay confidential, so the "
            "protected value can be recovered. That is Information Disclosure."
        ),
        "impact": "Protected values such as tokens or hashes can be recovered by an attacker.",
        "remediation": "Use the current recommended primitive from a maintained library.",
    },
    "unsafe-deserialization": {
        "title": "Unsafe deserialisation",
        "cwe": "CWE-502",
        "severity": "High",
        "stride": "Elevation of Privilege",
        "stride_reasoning": (
            "Deserialising attacker-influenced data can construct arbitrary objects and run code, "
            "which is Elevation of Privilege."
        ),
        "impact": "Code execution when a crafted payload is deserialised.",
        "remediation": "Use a safe format such as JSON and validate the schema before use.",
    },
    "vulnerable-dependency": {
        "title": "Vulnerable dependency",
        "cwe": "CWE-1104",
        "severity": "Medium",
        "stride": "Elevation of Privilege",
        "stride_reasoning": (
            "A pinned package version has a published advisory. The advisory describes the "
            "component that fails, so the STRIDE category follows from it; where the advisory "
            "allows remote code execution or session theft the effect is Elevation of Privilege "
            "or Spoofing, and the primary category chosen here is the more severe of the two."
        ),
        "impact": "Depends on the advisory: session leakage, denial of service or code execution.",
        "remediation": "Upgrade to a fixed version listed in the finding and re-run the tests.",
    },
    "informational": {
        "title": "Informational scanner note",
        "cwe": "",
        "severity": "Info",
        "stride": "Not mapped",
        "stride_reasoning": (
            "This is a hygiene note rather than an exploitable weakness: no attacker-controlled "
            "data reaches a dangerous operation on the reported line, so there is no STRIDE "
            "category to assign."
        ),
        "impact": "No direct security impact on its own.",
        "remediation": "No action required; keep it visible for context.",
    },
}

# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #

BANDIT_MAP = {
    "B608": "sql-injection",
    "B602": "command-injection",
    "B604": "command-injection",
    "B603": "command-injection",
    "B201": "debug-mode",
    "B105": "hardcoded-credential",
    "B106": "hardcoded-credential",
    "B107": "hardcoded-credential",
    "B324": "weak-crypto",
    "B311": "weak-crypto",
    "B301": "unsafe-deserialization",
    "B506": "unsafe-deserialization",
    "B701": "xss",
    "B404": "informational",
    "B607": "informational",
    "B101": "informational",
    "B110": "informational",
}

CWE_MAP = {
    "CWE-89": "sql-injection",
    "CWE-78": "command-injection",
    "CWE-22": "path-traversal",
    "CWE-489": "debug-mode",
    "CWE-94": "debug-mode",
    "CWE-798": "hardcoded-credential",
    "CWE-259": "hardcoded-credential",
    "CWE-79": "xss",
    "CWE-352": "csrf",
    "CWE-327": "weak-crypto",
    "CWE-328": "weak-crypto",
    "CWE-330": "weak-crypto",
    "CWE-502": "unsafe-deserialization",
}

HINT_MAP = {
    "sql injection": "sql-injection",
    "os command injection": "command-injection",
    "path traversal": "path-traversal",
    "security misconfiguration": "debug-mode",
    "hardcoded credentials": "hardcoded-credential",
    "xss": "xss",
    "csrf": "csrf",
    "vulnerable dependency": "vulnerable-dependency",
}


def classify(raw: dict) -> str:
    if raw.get("scanner") == "pip-audit":
        return "vulnerable-dependency"
    hint = (raw.get("category_hint") or "").strip().lower()
    if hint in HINT_MAP:
        return HINT_MAP[hint]
    rule = (raw.get("rule") or "").upper()
    if rule in BANDIT_MAP:
        return BANDIT_MAP[rule]
    cwe = (raw.get("cwe") or "").upper()
    if cwe in CWE_MAP:
        return CWE_MAP[cwe]
    text = f"{raw.get('title', '')} {raw.get('message', '')}".lower()
    for needle, category in (
        ("sql injection", "sql-injection"),
        ("command injection", "command-injection"),
        ("shell=true", "command-injection"),
        ("path traversal", "path-traversal"),
        ("debug", "debug-mode"),
        ("hardcoded", "hardcoded-credential"),
        ("cross-site scripting", "xss"),
        ("csrf", "csrf"),
    ):
        if needle in text:
            return category
    return "informational"


# --------------------------------------------------------------------------- #
# Code context
# --------------------------------------------------------------------------- #

REQUEST_SOURCE = re.compile(
    r"request\.(args|form|values|json|files|data|cookies|headers|view_args)\b"
)
SANITIZER = re.compile(r"(secure_filename|os\.path\.basename|basename\()")
SQL_FORMAT = re.compile(r"(%\s*\w|f\"|f'|\.format\(|\+\s*\w)")


class FileContext:
    """The file at the PR head, with just enough structure to validate a finding."""

    def __init__(self, path: str, text: str):
        self.path = path
        self.text = text
        self.lines = text.splitlines()
        self.functions: list[dict] = []
        try:
            tree = ast.parse(text)
        except SyntaxError:
            tree = None
        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    decorators = []
                    for decorator in node.decorator_list:
                        if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                            decorators.append(decorator.func.attr)
                        elif isinstance(decorator, ast.Attribute):
                            decorators.append(decorator.attr)
                    self.functions.append(
                        {
                            "name": node.name,
                            "start": node.lineno,
                            "end": getattr(node, "end_lineno", node.lineno),
                            "args": [arg.arg for arg in node.args.args],
                            "decorators": decorators,
                        }
                    )

    def line(self, number: int) -> str:
        if 1 <= number <= len(self.lines):
            return self.lines[number - 1]
        return ""

    def context(self, number: int, before: int = 3, after: int = 2) -> list[str]:
        start = max(1, number - before)
        end = min(len(self.lines), number + after)
        return [f"{n}: {self.lines[n - 1]}" for n in range(start, end + 1)]

    def enclosing(self, number: int) -> dict | None:
        candidates = [f for f in self.functions if f["start"] <= number <= f["end"]]
        return min(candidates, key=lambda f: f["end"] - f["start"]) if candidates else None

    def function_source(self, function: dict) -> str:
        return "\n".join(self.lines[function["start"] - 1 : function["end"]])


# --------------------------------------------------------------------------- #
# Correlation
# --------------------------------------------------------------------------- #

def correlate(raw_findings: list[dict]) -> list[dict]:
    """Merge findings that point at the same weakness.

    Two findings merge when they are in the same file, within two lines of each
    other, and share a canonical category. Scanners report the same SQL
    injection one or two lines apart (bandit points at the assignment, semgrep
    at the execute call), so a small window is required.
    """
    groups: list[dict] = []
    for raw in sorted(raw_findings, key=lambda r: (r["file"], r["line"])):
        category = classify(raw)
        placed = False
        for group in groups:
            if group["category"] != category or group["file"] != raw["file"]:
                continue
            if category == "vulnerable-dependency":
                # One finding per package version, with every advisory attached,
                # rather than one row per advisory id.
                first_ref = group["refs"][0]
                if (first_ref.get("package"), first_ref.get("installed_version")) != (
                    raw.get("package"),
                    raw.get("installed_version"),
                ):
                    continue
            if abs(group["line"] - raw["line"]) <= 2 or (
                raw["line"] <= group["end_line"] + 2 and group["line"] <= raw["end_line"] + 2
            ):
                group["refs"].append(raw)
                group["line"] = min(group["line"], raw["line"])
                group["end_line"] = max(group["end_line"], raw["end_line"])
                placed = True
                break
        if not placed:
            groups.append(
                {
                    "category": category,
                    "file": raw["file"],
                    "line": raw["line"],
                    "end_line": raw["end_line"],
                    "refs": [raw],
                }
            )

    # Hygiene notes (an unused-import style finding, a partial path warning) that
    # sit on or next to a real finding belong to that finding, not to a row of
    # their own.
    hosts = [g for g in groups if g["category"] != "informational"]
    merged: list[dict] = []
    for group in groups:
        if group["category"] == "informational":
            nearby = [
                candidate
                for candidate in hosts
                if candidate["file"] == group["file"]
                and candidate["line"] - 3 <= group["line"] <= candidate["end_line"] + 3
            ]
            host = min(
                nearby,
                key=lambda candidate: abs(candidate["line"] - group["line"]),
                default=None,
            )
            if host is not None:
                host["refs"].extend(group["refs"])
                continue
        merged.append(group)
    return merged


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #

def _sources_in(text: str) -> list[str]:
    return sorted(set(match.group(0) for match in REQUEST_SOURCE.finditer(text)))


def validate(group: dict, context: FileContext | None) -> dict:
    """Decide whether the flagged code is actually reachable with attacker input."""
    category = group["category"]
    line_no = group["line"]
    evidence: list[str] = []
    verdict = "needs_review"
    notes = ""

    if context is None:
        return {
            "verdict": "needs_review",
            "evidence": ["file could not be read at the PR head"],
            "function": None,
            "sources": [],
        }

    function = context.enclosing(line_no)
    function_source = context.function_source(function) if function else ""
    function_name = f"{function['name']}()" if function else "module scope"
    flagged = "\n".join(context.line(n) for n in range(line_no, group["end_line"] + 1))
    # At module level there is no enclosing function to read request data from,
    # so only the flagged statement itself can carry attacker input.
    sources = _sources_in(function_source if function else flagged)
    route_args = []
    if function and "route" in function["decorators"]:
        route_args = function["args"]
    evidence.append(f"{group['file']}:{line_no} `{context.line(line_no).strip()}`")
    if function:
        evidence.append(
            f"enclosing function {function_name} spans lines {function['start']}-{function['end']}"
        )
    if sources:
        evidence.append("request data read in this function: " + ", ".join(sources))
    if route_args:
        evidence.append("Flask route arguments (URL path values): " + ", ".join(route_args))

    if category == "sql-injection":
        formatted = bool(SQL_FORMAT.search(flagged)) or bool(SQL_FORMAT.search(function_source))
        if formatted and (sources or route_args):
            verdict = "confirmed"
            notes = "A formatted string is passed to the database together with request-controlled data."
        elif formatted:
            verdict = "needs_review"
            notes = "Query text is formatted but no request-controlled value was found in the function."
        else:
            verdict = "likely_false_positive"
            notes = "The query appears to use bound parameters; the scanner matched a nearby assignment."

    elif category == "command-injection":
        if "shell=True" not in flagged:
            verdict = "needs_review"
            notes = "shell=True was reported on a nearby line but not on the flagged statement."
        elif sources or route_args:
            verdict = "confirmed"
            notes = "The command is built from request data and executed through a shell."
        else:
            verdict = "likely_false_positive"
            notes = (
                "shell=True is used with a constant command and no request data, so the "
                "attacker cannot influence what runs. Worth tidying, not exploitable here."
            )

    elif category == "path-traversal":
        tainted = bool(REQUEST_SOURCE.search(flagged)) or any(
            re.search(rf"\b{re.escape(arg)}\b", flagged) for arg in route_args
        )
        if SANITIZER.search(flagged):
            verdict = "likely_false_positive"
            notes = "The name is passed through a sanitiser before it is used."
        elif tainted:
            verdict = "confirmed"
            notes = "A request-controlled name is joined onto a server path without normalisation."
        else:
            verdict = "needs_review"
            notes = "A path is built from a non-constant value; the source of that value is not visible here."

    elif category == "debug-mode":
        if re.search(r"debug\s*=\s*True", flagged):
            verdict = "confirmed"
            notes = "debug=True is set in code, so the Werkzeug debugger is reachable."
        else:
            verdict = "needs_review"
            notes = "Debug mode is set from a value that is not a literal here."

    elif category == "hardcoded-credential":
        if re.search(r"=\s*[\"'][^\"']{6,}[\"']", flagged):
            verdict = "confirmed"
            notes = "A literal secret is assigned in source."
        else:
            verdict = "needs_review"
            notes = "A credential-like name is assigned a non-literal value."

    elif category == "xss":
        if "|safe" in flagged or "render_template_string" in flagged:
            verdict = "confirmed"
            notes = "Request data is rendered into HTML without escaping."
        else:
            verdict = "needs_review"
            notes = "Output handling needs a manual look."

    elif category == "vulnerable-dependency":
        verdict = "confirmed"
        notes = "The pinned version is inside the affected range of a published advisory."

    elif category == "informational":
        verdict = "informational"
        notes = "Scanner hygiene note; no attacker-controlled data reaches the reported line."

    return {
        "verdict": verdict,
        "evidence": evidence,
        "function": function_name,
        "sources": sources,
        "notes": notes,
    }


# --------------------------------------------------------------------------- #
# Severity and confidence
# --------------------------------------------------------------------------- #

SEVERITY_ORDER = ["Info", "Low", "Medium", "High", "Critical"]


def _downgrade(severity: str) -> str:
    index = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 0
    return SEVERITY_ORDER[max(0, index - 1)]


def score(group: dict, validation: dict) -> tuple[str, str, str]:
    spec = CATEGORIES[group["category"]]
    severity = spec["severity"]
    verdict = validation["verdict"]
    scanners = {ref["scanner"] for ref in group["refs"]}

    if verdict == "likely_false_positive":
        severity = "Low"
    elif verdict == "informational":
        severity = "Info"
    elif verdict == "needs_review":
        severity = _downgrade(severity)

    if verdict == "confirmed" and len(scanners) >= 2:
        confidence = "High"
    elif verdict == "confirmed":
        confidence = "Medium"
    elif verdict in ("likely_false_positive", "informational"):
        confidence = "Medium" if len(scanners) >= 2 else "Low"
    else:
        confidence = "Medium" if len(scanners) >= 2 else "Low"

    confidence_reason = {
        "High": f"{len(scanners)} scanners agree and the code context confirms the data flow",
        "Medium": (
            f"{len(scanners)} scanner(s) reported it and the code context "
            + ("confirms" if verdict == "confirmed" else "does not settle")
            + " the data flow"
        ),
        "Low": "single scanner report without a confirmed data flow",
    }[confidence]
    return severity, confidence, confidence_reason


# --------------------------------------------------------------------------- #
# Fingerprints and false-positive records
# --------------------------------------------------------------------------- #

def fingerprint(group: dict, context: FileContext | None) -> str:
    """Stable identity of a finding: category, file and the exact code line.

    Scanner rule ids are deliberately left out so a record survives a scanner
    upgrade that renames a rule; the line itself is what the reviewer judged.
    """
    snippet = context.line(group["line"]).strip() if context else ""
    normalised = re.sub(r"\s+", " ", snippet)
    material = "|".join([group["category"], group["file"], normalised])
    return hashlib.sha1(material.encode("utf-8")).hexdigest()[:16]


def matches_false_positive(record: dict, group: dict, fp_hash: str, today: str) -> bool:
    if record.get("fingerprint") != fp_hash:
        return False
    expires = record.get("expires")
    if expires and str(expires) < today:
        return False
    scope_file = record.get("file")
    if scope_file and scope_file != group["file"]:
        return False
    scope_rule = record.get("rule")
    if scope_rule and scope_rule not in {ref["rule"] for ref in group["refs"]}:
        return False
    return True

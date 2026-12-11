# Security review: demo: add legacy export and ops status endpoints

Generated 2026-12-11T09:08:26Z by CyberRange Security Review Agent v1.0.0.

- Repository: `https://github.com/Rowaiinaa/CyberRange.git`
- Base: `main` (2f2dcef2ff99)
- Head: `demo/pr-security-review` (b9d0a68d98bd)

This review covers only the files and lines changed between base and head. It is a first pass for a human reviewer, not a replacement for one, and the agent has not modified any code.

## Summary

| Severity | Findings |
|---|---|
| Critical | 1 |
| High | 1 |
| Medium | 2 |
| Low | 0 |
| Info | 1 |
| **Total** | **5** |

5 finding(s) in this change: 4 confirmed by code context, 0 likely false positive, 1 suppressed by an approved false-positive record, 23 not reported because they are outside the diff.

## Scope

- Files reviewed: 1 (app.py)
- Added lines reviewed: 32
- Findings outside the diff and therefore not reported: 23

## Findings

### CR-001 OS command injection in ops_status() (Critical, High confidence)

- **File and lines:** `app.py:346`
- **Security category / STRIDE:** OS command injection / Elevation of Privilege
- **Why this STRIDE category:** The process is started through a shell and part of the command comes from the request, so the attacker can append their own shell syntax. Code that runs with the web server's operating system rights is a direct step from a web request to the host, which is Elevation of Privilege.
- **Validation verdict:** confirmed - The command is built from request data and executed through a shell.
- **Confidence basis:** 2 scanners agree and the code context confirms the data flow
- **Evidence:**
  - app.py:346 `output = subprocess.check_output(probe, shell=True, text=True)`
  - enclosing function ops_status() spans lines 344-347
  - request data read in this function: request.args
- **Potential impact:** Remote command execution as the account running the Flask process: reading files, credentials and the SQLite database, or pivoting to the rest of the host.
- **Recommended remediation:** Do not use shell=True. Pass an argument list and validate the input against an allowlist, for example subprocess.run(["uptime"], check=True).
- **Scanner evidence:** bandit `B602` (HIGH): subprocess call with shell=True identified, security issue.; semgrep `tmp.cyberrange.security_agent.rules.cyberrange-shell-true` (ERROR): A subprocess is started through a shell, so shell syntax in the command runs.
- **Human-review status:** Needs human review
- **Fingerprint:** `88eeb2db9edc41de`

### CR-002 SQL injection in legacy_export() (High, High confidence)

- **File and lines:** `app.py:335`
- **Security category / STRIDE:** SQL injection / Tampering
- **Why this STRIDE category:** The SQL text is assembled from request data instead of being passed as a bound parameter, so the attacker controls part of the statement the database executes. That lets them change rows in the database (Tampering) and read rows they were never meant to see (Information Disclosure, recorded as a secondary impact).
- **Validation verdict:** confirmed - A formatted string is passed to the database together with request-controlled data.
- **Confidence basis:** 2 scanners agree and the code context confirms the data flow
- **Evidence:**
  - app.py:335 `query = "SELECT * FROM submissions WHERE team_id = %s" % team_id`
  - enclosing function legacy_export() spans lines 333-339
  - request data read in this function: request.args
- **Potential impact:** An authenticated player can change the WHERE clause of the query to return other teams' rows, or stack further statements depending on the driver. Against the login query the same flaw allows authentication as another user.
- **Recommended remediation:** Pass the value as a bound parameter and keep the SQL text constant, for example db().execute("SELECT ... WHERE team_id = ?", (team_id,)). Never use %, f-strings, .format() or concatenation to build a query.
- **Scanner evidence:** bandit `B608` (MEDIUM): Possible SQL injection vector through string-based query construction.; semgrep `tmp.cyberrange.security_agent.rules.cyberrange-sql-string-format` (ERROR): Request data reaches a SQL statement that is assembled with string formatting instead of bound parameters.
- **Human-review status:** Needs human review
- **Fingerprint:** `fa90878bd8bd3e2e`

### CR-003 Path traversal in file handling in legacy_file() (Medium, Medium confidence)

- **File and lines:** `app.py:353`
- **Security category / STRIDE:** Path traversal in file handling / Information Disclosure
- **Why this STRIDE category:** A request-controlled name is joined onto a server directory without normalisation, so the path can leave that directory. The effect is reading files the user should not reach, which is Information Disclosure.
- **Validation verdict:** confirmed - A request-controlled name is joined onto a server path without normalisation.
- **Confidence basis:** 1 scanner(s) reported it and the code context confirms the data flow
- **Evidence:**
  - app.py:353 `path = os.path.join(app.config["UPLOAD_FOLDER"], filename)`
  - enclosing function legacy_file() spans lines 352-354
  - Flask route arguments (URL path values): filename
- **Potential impact:** A player can download files outside the uploads directory, for example the SQLite database that holds every flag hash and password hash.
- **Recommended remediation:** Resolve the path, confirm it stays inside the upload directory, and only then send it; reject anything else with 404. os.path.basename alone is not enough on its own if nested directories are allowed.
- **Scanner evidence:** semgrep `tmp.cyberrange.security_agent.rules.cyberrange-path-traversal` (ERROR): A request-controlled name is joined onto a server path and sent or opened without normalisation, so it can leave the intended directory.
- **Human-review status:** Needs human review
- **Fingerprint:** `af947f0792ae7e8f`

### CR-004 Vulnerable dependency: requests 2.19.0 (5 advisories) (Medium, Medium confidence)

- **File and lines:** `requirements.txt:4`
- **Security category / STRIDE:** Vulnerable dependency / Elevation of Privilege
- **Why this STRIDE category:** requests 2.19.0 is pinned in requirements.txt, and the advisory range covers that version. A pinned package version has a published advisory. The advisory describes the component that fails, so the STRIDE category follows from it; where the advisory allows remote code execution or session theft the effect is Elevation of Privilege or Spoofing, and the primary category chosen here is the more severe of the two.
- **Validation verdict:** confirmed - The pinned version is inside the affected range of a published advisory.
- **Confidence basis:** 1 scanner(s) reported it and the code context confirms the data flow
- **Evidence:**
  - requirements.txt:4 `requests==2.19.0`
- **Potential impact:** Depends on the advisory: session leakage, denial of service or code execution.
- **Recommended remediation:** Upgrade to a fixed version listed in the finding and re-run the tests.
- **Scanner evidence:** pip-audit `PYSEC-2018-28` (UNKNOWN): The Requests package before 2.20.0 for Python sends an HTTP Authorization header to an http URI upon receiving a same-hostname https-to-http redirect, which mak; pip-audit `PYSEC-2023-74` (UNKNOWN): ### Impact  Since Requests v2.3.0, Requests has been vulnerable to potentially leaking `Proxy-Authorization` headers to destination servers, specifically during; pip-audit `PYSEC-2026-1873` (UNKNOWN): When using a `requests.Session`, if the first request to a given origin is made with `verify=False`, TLS certificate verification may remain disabled for all su; pip-audit `PYSEC-2026-1872` (UNKNOWN): ### Impact  Due to a URL parsing issue, Requests releases prior to 2.32.4 may leak .netrc credentials to third parties for specific maliciously-crafted URLs.  #; pip-audit `PYSEC-2026-2275` (UNKNOWN): ### Impact The `requests.utils.extract_zipped_paths()` utility function uses a predictable filename when extracting files from zip archives into the system temp
- **Human-review status:** Needs human review
- **Fingerprint:** `50c8839d0799cb97`

### CR-005 Consider possible security implications associated with the subprocess module (Info, Low confidence)

- **File and lines:** `app.py:1`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - app.py:1 `import os, sqlite3, secrets, subprocess`
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B404` (LOW): Consider possible security implications associated with the subprocess module.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `e7825b6ea681b32b`

## Suppressed by approved false-positive records

These matches were suppressed because a reviewer approved them as false positives. The record is scoped to this exact code line and file, and it expires.

| Finding | File:line | Rule | Approved by | Approved at | Expires |
|---|---|---|---|---|---|
| OS command injection | `app.py:357` | B602 | demo reviewer (sample record, not a real approval) | 2026-12-11 | 2026-12-31 |

## What was and was not scanned

| Scanner | Status | Raw findings | Note |
|---|---|---|---|
| bandit | ok | 5 |  |
| semgrep | ok | 7 |  |
| pip-audit | ok | 50 |  |

Every requested scanner ran and nothing in the diff was skipped.

## Findings outside this PR's diff

The scanners also reported these lines, which this PR does not change. They are listed so the reviewer knows the diff view is narrow, not to widen the review.

- semgrep `tmp.cyberrange.security_agent.rules.cyberrange-path-traversal` at `app.py:256`
- semgrep `tmp.cyberrange.security_agent.rules.cyberrange-path-traversal` at `app.py:258`
- pip-audit `PYSEC-2026-1377` at `requirements.txt:1`
- pip-audit `PYSEC-2026-2151` at `requirements.txt:1`
- pip-audit `PYSEC-2026-2046` at `requirements.txt:2`
- pip-audit `PYSEC-2026-2044` at `requirements.txt:2`
- pip-audit `PYSEC-2026-2320` at `requirements.txt:2`
- pip-audit `PYSEC-2026-4312` at `requirements.txt:2`
- pip-audit `PYSEC-2026-1845` at `requirements.txt:3`
- pip-audit `PYSEC-2024-60` at `requirements.txt:1`
- pip-audit `PYSEC-2026-215` at `requirements.txt:1`
- pip-audit `PYSEC-2019-133` at `requirements.txt:1`
- pip-audit `PYSEC-2019-132` at `requirements.txt:1`
- pip-audit `PYSEC-2020-148` at `requirements.txt:1`
- pip-audit `PYSEC-2026-1995` at `requirements.txt:1`
- ... and 8 more

## Human review

This agent does not change, commit or merge code. A reviewer is required to:

1. Read each finding and confirm or reject the validation verdict.
2. Fix confirmed issues in a normal pull request, with the regression tests for the fix.
3. Record rejected findings with the agent's `--record-false-positive` option, which needs the reviewer's name and a reason.
4. Sign off below.

| Reviewer | Date | Decision | Notes |
|---|---|---|---|
|  |  |  |  |

## Reproduce this review

```bash
python -m security_agent.cli --repo . --base main --head demo/pr-security-review
```

# CyberRange — Security Review Agent

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.

## Status

Complete. The agent lives in `security_agent/`, runs in CI from
`.github/workflows/security-review.yml`, and produces the reports in
`security_reports/`. The run recorded in those reports is described at the end of
this file.

## Requirements and where each one is met

| Requirement | Where it is met |
|---|---|
| Review only files and lines changed in the PR | `changes.py` parses `git diff --unified=0` between the PR base and head and keeps the added line numbers. `cli.py` keeps only findings on or within two lines of an added line (exact line for dependency findings) and lists everything else under "Findings outside this PR's diff". |
| Run at least two security scanners | `scanners.py` runs three: bandit (default rules), semgrep (the rules in `rules/semgrep.yml`) and pip-audit against `requirements.txt`. |
| Normalize results into a common finding format | `scanners.py` converts every scanner's JSON into one record: scanner, rule, file, line, end line, message, raw severity, CWE, code. |
| Correlate duplicate or related findings | `analysis.correlate()` merges findings in the same file within two lines of each other with the same category into one finding with several pieces of scanner evidence, folds hygiene notes into the nearest real finding, and groups dependency advisories per package version. |
| Validate findings using code context | `analysis.validate()` parses the file at the PR head, finds the enclosing function, and looks for request-controlled input reaching the flagged line. The verdict is `confirmed`, `needs_review`, `likely_false_positive` or `informational`, and the evidence is printed in the report. |
| Distinguish actionable issues from likely false positives | The verdict plus the severity adjustment: a likely false positive drops to Low, an informational note to Info, and both keep the reason in the report. |
| Map findings to STRIDE with reasoning | `analysis.CATEGORIES` holds a STRIDE letter and a paragraph of reasoning per category; the report prints the category, the letter and the reasoning for every finding. |
| Assign severity and confidence with evidence | `analysis.score()` derives both from the category, the verdict and the number of scanners that agree, and the report states the basis ("2 scanners agree and the code context confirms the data flow"). |
| Keep a record of reviewed false positives, human-approved and scoped | `false_positives.yml` plus `--record-false-positive`, which refuses to write a record without `--approved-by` and `--reason`. A record is scoped to the file, the rule and a fingerprint of the exact code line, and can expire. |
| Handle scanner errors gracefully and report what was not scanned | Every scanner call is wrapped. A missing tool, a crash, a timeout or a non-JSON reply becomes a status of `unavailable` or `error` with the message, and the report lists it under "What was and was not scanned". Verified by running the agent with an interpreter that has none of the three tools installed. |
| Generate both Markdown and JSON reports | `report.py` writes `security_reports/security-review-<timestamp>-<slug>.md` and the matching `.json`. |
| Integrate with GitHub Actions on PR events and upload the report as an artifact | `.github/workflows/security-review.yml` runs on `opened`, `synchronize`, `reopened` and `ready_for_review`, writes the Markdown into the job summary and uploads `security_reports/` as the `security-review-report` artifact. |
| Require human review; never modify, commit or merge code | The agent only reads. It has no write path, the workflow runs with `contents: read`, and every finding carries a human-review status plus a sign-off table in the report. |

## Report contents

Every finding in the Markdown and JSON reports carries:

- finding ID and title
- file and line numbers
- severity and confidence, with the basis for the confidence
- security category and STRIDE mapping, with the reasoning
- evidence: the flagged line, the enclosing function, the request sources found
- validation verdict and what it means for this finding
- potential impact
- recommended remediation
- scanner evidence: which scanner, which rule, what it said
- human-review status
- fingerprint, used to record a false positive

## Deliverables

- Agent implementation: `security_agent/`
- GitHub Actions workflow: `.github/workflows/security-review.yml`
- Generated reports: `security_reports/`
- Completed challenge: this file
- Documentation: `security_agent/README.md`

## The recorded run

The reports in `security_reports/` were produced on 11 December 2026 against a
demonstration pull request built on top of `main` at `2f2dcef`, because the
repository has no open pull request that introduces new code. The demonstration
branch adds three endpoints to `app.py` and one dependency to `requirements.txt`,
so the scanners have something to find on changed lines.

What the run produced:

| Finding | Severity | Verdict | Scanners |
|---|---|---|---|
| OS command injection in `ops_status()` | Critical | confirmed | bandit B602, semgrep `cyberrange-shell-true` |
| SQL injection in `legacy_export()` | High | confirmed | bandit B608, semgrep `cyberrange-sql-string-format` |
| Path traversal in `legacy_file()` | Medium | confirmed | semgrep `cyberrange-path-traversal` |
| Vulnerable dependency: requests 2.19.0 (5 advisories) | Medium | confirmed | pip-audit |
| `shell=True` with a constant command | Low | likely false positive, then suppressed by a sample approved record | bandit B602, semgrep |
| subprocess import note | Info | informational | bandit B404 |

The same review was also run against the repository's own history, base `4816abc`
(the vulnerable starter) to head `main`. It reported nothing on the lines the fix
pull requests added, and listed the pre-existing issues that the diff does not
touch under "Findings outside this PR's diff", which is the intended behaviour for
a change-scoped review.

## Reproduce

Install the tooling, then point the agent at any branch that changes code:

```bash
pip install -r security_agent/requirements.txt
python -m security_agent.cli --base main --head <your-branch> \
  --pr-title "what this branch changes"
```

The demonstration branch used for the recorded reports was local to the machine
that produced them; it was not pushed. Once a real pull request is opened, the
workflow produces the same pair of reports for it and uploads them as an
artifact, so the files in `security_reports/` can be replaced by that run.

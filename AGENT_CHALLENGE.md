# CyberRange Security Review Agent

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues. It does not replace human review.

## Status

Complete. The agent lives in `security_agent/`, runs in CI from
`.github/workflows/security-review.yml`, and writes its reports into
`security_reports/`.

It has run twice:

- **11 December 2026**, against a demonstration branch on the machine that built it. That branch was never pushed. The run found and confirmed real vulnerabilities in the code the branch added.
- **12 December 2026**, against pull request #15 ("Fix CSRF (F-09)"), inside GitHub Actions. That is a real review of a real pull request, and its output is mostly noise because the diff is almost all test code.

Both runs, what each covered and what each found, are described below. Neither is oversold.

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
- Reports: `security_reports/`, four files, one pair per run
  - `security-review-20261211T090826Z-local.md` and `.json` (the 11 December run)
  - `security-review-20261212T175552Z-pr15.md` and `.json` (the 12 December run)
- Completed challenge: this file
- Documentation: `security_agent/README.md`

## Run 1, 11 December 2026: demonstration branch

- Base: `main` at `2f2dcef`. Head: `demo/pr-security-review` at `b9d0a68`.
- The branch adds three endpoints to `app.py` (`ops_status()`, `legacy_export()`, `legacy_file()`) and pins `requests==2.19.0` in `requirements.txt`, so the scanners have something to find on changed lines.
- The branch existed only on the machine that produced the report. It was never pushed, so the run cannot be reproduced from the repository. That is why the agent was later pointed at a real pull request.
- Coverage: 32 added lines. The scope line counts Python files only, so it reports one file, `app.py`, while the dependency finding sits on `requirements.txt` line 4.
- 5 findings reported, 4 of them confirmed by code context. 23 scanner hits on lines outside the diff were listed and not reported, which is the intended behaviour for a change-scoped review.

| Finding | Severity | Verdict | Scanners |
|---|---|---|---|
| OS command injection in `ops_status()` (CR-001, `app.py:346`) | Critical | confirmed | bandit B602, semgrep `cyberrange-shell-true` |
| SQL injection in `legacy_export()` (CR-002, `app.py:335`) | High | confirmed | bandit B608, semgrep `cyberrange-sql-string-format` |
| Path traversal in `legacy_file()` (CR-003, `app.py:353`) | Medium | confirmed | semgrep `cyberrange-path-traversal` |
| Vulnerable dependency: requests 2.19.0, 5 advisories (CR-004, `requirements.txt:4`) | Medium | confirmed | pip-audit |
| subprocess import note (CR-005, `app.py:1`) | Info | informational | bandit B404 |

A sixth match, `shell=True` with a constant command at `app.py:357`, is listed under "Suppressed by approved false-positive records". The record is a sample that demonstrates the mechanism and says so in the report: it is not a real human approval.

The same review was also run against the repository's own history, base `4816abc` (the vulnerable starter) to head `main`. It reported nothing on the lines the fix pull requests added, and listed the pre-existing issues the diff does not touch under "Findings outside this PR's diff".

What this run shows: when the diff touches request handling, the pipeline carries a scanner hit through to a confirmed finding. `validate()` found `request.args` or a Flask route argument reaching a shell, a SQL string and a file path in the enclosing function, two scanners agreed on two of them, and the report states that basis. Two of the confirmed findings are the same classes the manual code review found by hand (F-01, SQL injection in login, and F-03, path traversal in the file download). Command injection is a class the manual review did not cover.

What it does not show: this is deliberately vulnerable code written for the demonstration, not a finding about the shipped application. It proves the agent works, not that the application is clean.

## Run 2, 12 December 2026: pull request #15

- Pull request: #15, "Fix CSRF (F-09)", which closes issue #14. Merged 2026-12-12T17:57:34Z.
- Base: `729be2d`. Head: `67bd3a1`, the pull request's merge ref. Its tree is identical to the branch head `7aaa39d`, so the code reviewed is the code that merged.
- The report was generated at 2026-12-12T17:55:52Z inside GitHub Actions, from a path under `/home/runner/work/`. This is a real CI run on a real pull request, not a local one.
- Coverage: 4 files and 288 added lines, `app.py` (36), `tests/conftest.py` (16), `tests/test_csrf.py` (223, a new file) and `tests/test_regression.py` (13). 73 scanner hits outside the diff were listed and not reported.
- All three scanners ran: bandit ok with 130 raw results, semgrep ok with 1, pip-audit ok with 13.

| Severity | Findings |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 6 |
| Low | 0 |
| Info | 34 |
| **Total** | **40** |

The report states the verdicts plainly: **0 confirmed by code context**, 0 likely false positive, 0 suppressed. Every one of the 40 is `needs_review` or `informational`, at Low confidence, with the same confidence basis: a scanner report without a confirmed data flow.

All six Medium findings are bandit `B105` (hardcoded password) on test data:

| Finding | File:line | What bandit matched |
|---|---|---|
| CR-001 | `tests/test_csrf.py:74` | an empty `csrf_token` in a parametrized list of bad requests |
| CR-002 | `tests/test_csrf.py:88` | `"password": "longpassword"` |
| CR-003 | `tests/test_csrf.py:182` | `"password": "longpassword"` |
| CR-004 | `tests/test_regression.py:38` | `"password": "wrong"` |
| CR-005 | `tests/test_regression.py:166` | `"password": "nope"` |
| CR-006 | `tests/test_regression.py:171` | `"password": "MayaPass!2026"`, a demo account password |

All 34 Info findings are bandit `B101` (use of `assert`) in test files: 26 in `tests/test_csrf.py`, 6 in `tests/test_regression.py`, 2 in `tests/conftest.py`.

`app.py`, the file that actually implements the CSRF protection, produced no findings.

### Why this run's output is noisy

The diff is almost entirely test code: 252 of the 288 added lines are in `tests/`, 87 percent. Three things follow from that.

1. `B105` fires on a credential-like keyword (`password`, `csrf_token`) assigned a literal. A test suite is full of those on purpose. `"longpassword"`, `"wrong"` and `"nope"` are inputs written to be rejected; `MayaPass!2026` is the demo password the suite signs in with; the empty token is one of the bad requests the CSRF test posts.
2. `B101` fires on every `assert`, which is how pytest tests are written. One per test function is normal, not a defect.
3. `validate()` confirms a finding when request data reaches the flagged line inside the enclosing function. In a test there is no request data flow, so nothing can be confirmed. That is why the report says 0 confirmed rather than claiming a finding.

The 11 December run was the opposite shape. It changed application code, where `request.args` and a route argument reach `subprocess`, a SQL string and a file path, so the code context could confirm what the scanners reported.

This is a configuration gap, not a wrong finding: the default bandit ruleset is being run over `tests/`, where `B101` and `B105` are expected. Excluding the test tree from those two rules would take this report from 40 findings to almost none without hiding anything in `app.py`. That change has not been made in this submission, so the noise is still there for a reviewer to see.

### What a reviewer should take from each run

- **From 11 December:** the agent can take a scanner hit on changed application code and confirm it against the surrounding code, with two scanners agreeing and the data flow printed as evidence. It did that for command injection, SQL injection and a vulnerable dependency. It is a demonstration on deliberately vulnerable code.
- **From 12 December:** the agent runs end to end in CI on a real pull request, stays inside the diff, keeps 73 out-of-scope hits out of the report, and does not confirm anything it cannot back up. Read the six Medium hits as test fixtures to dismiss, not as six secrets in the product. The useful line in that report is "0 confirmed by code context", not the total of 40.
- **What neither run shows:** no finding is not a clean bill of health. Nothing in the ruleset checks CSRF correctness, so the quiet result on `app.py` in run 2 says the scanners had nothing to say about that change, not that the change is secure. The regression tests and the manual review are what support the CSRF fix.

## Reproduce

Install the tooling, then point the agent at any branch or pull request that changes code:

```bash
pip install -r security_agent/requirements.txt
python -m security_agent.cli --base main --head <your-branch> \
  --pr-title "what this branch changes"
```

The 12 December review, with the same base and head the report records:

```bash
python -m security_agent.cli --repo . \
  --base 729be2d70baed21d9bafb9d83876a17f43d6d552 \
  --head 67bd3a1071fd7ee1df88814f208e0088f96ae806 \
  --pr-number 15 --pr-title "Fix CSRF (F-09)"
```

The 11 December run cannot be reproduced, because `demo/pr-security-review` was never pushed. Its report is kept in `security_reports/` as the record of what it produced.

On any new pull request the workflow runs the same review and uploads the pair of reports as the `security-review-report` artifact, so `security_reports/` can keep growing with one pair per review.

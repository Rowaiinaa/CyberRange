# CyberRange Security Review Agent

An AI-assisted security review for pull requests against the CyberRange Flask
application. It reads the diff, runs three scanners on the changed files, checks
what they report against the surrounding code, and writes a Markdown report and a
JSON report for a human reviewer.

The agent is read-only. It never edits, commits, pushes or merges code, and the
workflow it runs in has read-only repository permissions. A person makes every
decision about a finding.

## What a review does

1. **Change detection.** `git diff` between the pull request base and head gives
   the changed files and the exact added line numbers. Everything after this step
   is limited to those lines, plus a two-line window because scanners often point
   at the assignment above the sink (bandit reports the SQL string, semgrep
   reports the `execute` call). Dependency findings use the exact line only.
2. **Scanning.** The changed files are written to a temporary directory at the
   head commit, so a local run never reviews uncommitted edits, and the three
   scanners run there:
   - **bandit** with its default rules
   - **semgrep** with the rules in `rules/semgrep.yml` (kept in the repository so
     the review does not depend on fetching a ruleset from the registry)
   - **pip-audit** against `requirements.txt`, for known advisories in pinned
     packages
3. **Normalisation and correlation.** Every scanner result becomes one shape:
   scanner, rule, file, line, message, raw severity, CWE. Findings in the same
   file within two lines of each other with the same category become one finding
   with several pieces of scanner evidence. Dependency advisories are grouped per
   package version, not per advisory id.
4. **Contextual validation.** For each finding the agent parses the file, finds
   the enclosing function, and looks for request-controlled input (`request.args`,
   `request.form`, `request.view_args`, or a Flask route argument) reaching the
   flagged line. That produces a verdict: `confirmed`, `needs_review`,
   `likely_false_positive` or `informational`.
5. **STRIDE and scoring.** The category maps to a STRIDE letter with reasoning
   written for that category, and severity and confidence are derived from the
   category plus the verdict plus how many scanners agree.
6. **False-positive records.** A reviewer can record a rejected finding. The
   record needs the reviewer's name, a reason, the fingerprint of the exact code
   line, and optionally an expiry date.
7. **Reporting.** `security_reports/security-review-<timestamp>-<slug>.md` and the
   matching `.json`.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt            # the application
pip install -r security_agent/requirements.txt   # the review tooling
```

Requires Python 3.10 or newer. `git` must be on the PATH.

## Running a review locally

```bash
python -m security_agent.cli --base origin/main --head HEAD
```

Options:

| Option | Meaning |
|---|---|
| `--repo` | Path to the checkout, default `.` |
| `--base` | Base ref or SHA, default `$GITHUB_BASE_SHA`, then `HEAD~1` |
| `--head` | Head ref or SHA, default `$GITHUB_SHA`, then `HEAD` |
| `--out-dir` | Where the reports go, default `security_reports` |
| `--semgrep-config` | Use another semgrep ruleset |
| `--fp-file` | Use another false-positive record file |
| `--pr-number`, `--pr-title` | Put the pull request details in the report header |
| `--fail-on` | Exit non-zero at or above a severity, default `none` (never blocks) |

Example against this repository's own history:

```bash
python -m security_agent.cli --base 4816abc --head main --pr-title "merged fix PRs"
```

Exit codes: `0` review completed (findings do not fail the run unless `--fail-on`
asks for it), `1` a finding reached the `--fail-on` threshold, `2` the review could
not run (for example not a git checkout, or a bad ref).

## Running in CI

`.github/workflows/security-review.yml` runs on `opened`, `synchronize`,
`reopened` and `ready_for_review` pull request events. It checks out the full
history, installs the tooling, runs the review with the pull request's base and
head SHAs, writes the Markdown report into the job summary, and uploads
`security_reports/` as the `security-review-report` artifact. The job has
`contents: read` only, so the agent cannot push even if something went wrong.

## How a reviewer uses the result

1. Open the job summary or the artifact. The top table gives counts per severity.
2. Read each finding. It carries the file and line, the scanner evidence, the
   validation verdict with the data-flow evidence the agent found, the STRIDE
   category with reasoning, the impact, the remediation, and a fingerprint.
3. Decide. A `confirmed` finding should be fixed in a normal pull request, with a
   regression test. A `likely_false_positive` should be either dismissed with a
   recorded false positive or fixed if the reviewer disagrees.
4. Record dismissals:

   ```bash
   python -m security_agent.cli --record-false-positive <fingerprint> \
     --approved-by "reviewer name" --reason "why this is not an issue" \
     --expires 2027-01-31
   ```

   This writes a record to `security_agent/false_positives.yml`, scoped to the
   file, the rule and the exact code line. The agent will not create a record
   without `--approved-by` and `--reason`. Records can be reviewed in a pull
   request like any other change.
5. Sign the table at the end of the report.

## False-positive records

`security_agent/false_positives.yml` holds the records. A record matches only
when the fingerprint, the file and the rule all match, and it is ignored after
`expires`. The fingerprint is a hash of the category, the file and the exact code
line, so a record stops applying as soon as the line changes.

The file ships with one sample record created during the demonstration run. Its
`approved_by` value says it is a sample and not a real approval. Delete it before
the first real review:

```bash
python - <<'PY'
import yaml
path = "security_agent/false_positives.yml"
data = yaml.safe_load(open(path))
data["records"] = []
yaml.safe_dump(data, open(path, "w"), sort_keys=False)
PY
```

## Limitations

These are real limits of the current implementation, not disclaimers:

- **Validation is heuristic.** The data-flow check is a regular expression over
  the enclosing function, not a full taint analysis. It does not follow values
  across functions, through the database, or through template rendering. A
  `confirmed` verdict means "request data appears to reach this sink in this
  function", and a reviewer still has to agree.
- **Module-level findings** have no enclosing function, so only the flagged line
  itself is inspected for request data.
- **The semgrep ruleset is small.** Five rules cover SQL string building, path
  traversal, `shell=True`, debug mode and hardcoded secrets. Anything else rests
  on bandit's defaults and on pip-audit advisories. Adding rules to
  `rules/semgrep.yml` extends coverage; the agent picks them up automatically.
- **pip-audit needs network access** to the advisory database. Without it the
  scanner reports `error` and the report says the dependencies were not checked.
- **Dependency severity is coarse.** pip-audit does not return a CVSS score, so
  every dependency finding starts at Medium and the reviewer decides from the
  advisory text.
- **Python only.** Bandit and the semgrep rules target Python; other file types in
  the diff are listed as not scanned.
- **The two-line window** means a finding one or two lines away from an added
  line is kept. It can attribute a pre-existing problem to a PR that merely
  touched a nearby line.
- **No secrets scanning, no authentication or business-logic testing.** The agent
  does not log in, submit flags or exercise the application. It reads code.
- **The STRIDE mapping is a rule table**, one entry per category. It explains the
  category, not the individual instance.
- **Scanners have their own false positives.** That is what the validation step
  and the false-positive records are for; neither removes the need for review.

## Files

| Path | Purpose |
|---|---|
| `cli.py` | Argument parsing and the review pipeline |
| `changes.py` | Changed files and added line numbers from git |
| `scanners.py` | bandit, semgrep and pip-audit runners, normalised output, graceful failure |
| `analysis.py` | Categories, correlation, validation, STRIDE, severity, fingerprints |
| `report.py` | Markdown and JSON rendering |
| `rules/semgrep.yml` | The semgrep ruleset |
| `false_positives.yml` | Reviewer-approved false-positive records |
| `requirements.txt` | Review tooling dependencies |

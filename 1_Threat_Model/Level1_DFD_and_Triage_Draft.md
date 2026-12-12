# CyberRange — Level 1 DFD and Threat Triage Draft

**Status:** Draft based on the supplied ZIP (current `main` snapshot) and its `TESTING_REPORT.md`. The original Microsoft Threat Modeling Tool model/export and the project brief are absent, so this is not a replacement for or a verified recount of that model.

## System boundary and assumptions

CyberRange is a Flask web application using SQLite and a local upload folder. Players, authors, and admins use a browser. The app reads/writes the database and serves uploaded challenge files. GitHub Actions separately runs tests and, on pull requests, a read-only security review agent. This DFD focuses on the application, not GitHub internals.

## Level 1 data flow diagram

```mermaid
flowchart LR
  Player[External entity: Player]
  Author[External entity: Author]
  Admin[External entity: Admin]
  Browser[Browser / session cookie]
  App[Process P1: Flask CyberRange routes, auth, templates]
  DB[(Data store D1: SQLite
users, teams, competitions,
challenges, submissions, solves,
announcements)]
  Upload[(Data store D2: uploaded challenge files)]
  GH[External service: GitHub Actions]
  Agent[Process P2: read-only security review agent]
  Repo[(Data store D3: source repository and reports)]

  Player -->|credentials, search, flags, team actions| Browser
  Author -->|challenge and announcement content, uploads| Browser
  Admin -->|management actions| Browser
  Browser -->|HTTP requests + session cookie| App
  App -->|HTML / JSON / downloads| Browser
  App -->|queries and updates| DB
  DB -->|account, challenge, score, team data| App
  App -->|read/write uploads| Upload
  Upload -->|requested challenge file| App
  GH -->|workflow event, source checkout| Agent
  Agent -->|read changed files and scanner results| Repo
  Agent -->|Markdown/JSON report artifact| GH
```

### Trust boundaries

1. **Internet/user device ↔ Flask app:** all HTTP inputs, cookies, uploaded files, and returned HTML/JSON cross this boundary. Treat browser-supplied values as untrusted.
2. **Flask app ↔ SQLite:** the app process can read and alter identity, authorization, challenge, submission, and score records.
3. **Flask app ↔ upload directory:** author-provided files enter storage; authenticated users request files through the download route.
4. **GitHub event/source ↔ Actions runner/agent:** pull request code is untrusted input to scanners and the agent. Workflow permissions should remain read-only; reports leave via the Actions artifact channel.

### Assets

- User passwords (stored as password hashes), account identities, roles, and signed session cookies.
- Team membership and invite codes.
- Unpublished challenge descriptions, hints, flag hashes, and challenge files.
- Submitted flags, solve records, points, and leaderboard integrity.
- Announcement/challenge content rendered in other users' browsers.
- Application secret key and uploaded evidence files.
- Source code, dependency versions, and security-review reports in CI.

## Threat triage register

This register records what can be supported from the ZIP. It preserves the two original ID namespaces rather than silently treating `F3` and `F-03` as the same ID.

| Source label | Threat / asset | Attacker role and preconditions | Status supported by ZIP | Evidence / next step |
|---|---|---|---|---|
| Test report F1 | SQL injection in login; account access | Unauthenticated remote user submits crafted login identity | Reported fixed | Current `app.py` uses SQL placeholders; regression cases are in `tests/test_regression.py`. |
| Test report F2 | SQL injection in search; challenge data | Authenticated player submits crafted query | Reported fixed | Current search query uses placeholders; regression cases cover quotes and a tautology payload. |
| Test report F3 | Profile role escalation; admin/author functions | Authenticated player submits a role value to profile update | Reported fixed | Tests assert player remains player and profile form has no role field. |
| Test report F4 | Duplicate score / replay; leaderboard integrity | Team member submits a correct flag more than once | Sequential replay fixed; concurrency unverified | Test sends twice sequentially. `submit()` does check-then-insert without a schema uniqueness constraint; add a concurrent test and unique constraint/transactional guard. |
| Test report F5 | Cross-team activity and challenge secret exposure | Authenticated player requests another team's activity or hidden challenge data | Reported fixed | Tests check 403 for other-team activity, omit submitted flags and hide flag hash/unpublished API entries. |
| Test report F6 | Debug mode exposure; server internals | Attacker reaches deployed app with debug enabled | Reported fixed | Current app starts with `debug=False`; tests check app debug and no console route. |
| Test report F7 | Demo credentials exposed; privileged account access | Unauthenticated visitor reads login page, then uses known demo password if account exists | Reported fixed in login page; seeded accounts remain in `setup()` | Verify deployment never ships seeded accounts/passwords. Test only checks page text, not removal of demo accounts. |
| Test report F8 | Predictable Flask signing key; session integrity | Attacker knows/reuses a fixed key in a deployed instance | Reported fixed | Current key uses environment or fresh random value; tests verify both. |
| Risk-assessment F-03 | Path traversal in challenge-file download; local files | Authenticated user submits traversal path | **Conflicting evidence** | Current route uses `safe_join`; tests expect traversal requests to return 404. `TESTING_REPORT.md` says open and describes a different implementation. Confirm exact commit/runtime before classifying. |
| Risk-assessment F-06 | XSS / unsafe template rendering; user sessions and browser integrity | Author posts announcement or user supplies search input; victim views page | Appears present in current snapshot | `page()` renders the assembled `body` as a Jinja template; dashboard/search build HTML from data; challenge description uses `|safe`. Add/inspect payload tests and remediate safely. |
| Risk-assessment F-09 | CSRF; authenticated state changes | Victim is logged in and browser sends a cookie on a cross-site state-changing request | No explicit CSRF token visible | State-changing POSTs have no token in shown code. Cookie SameSite=Lax may reduce some cross-site cases; verify deployment/browser assumptions and add CSRF tests/protection. |

## Count discrepancy

The handoff says the Microsoft Threat Modeling Tool summary has **261** threats, while “Model Issues” has **252**. The ZIP contains no `.tm7` model or export, so the correct count cannot be established here. Reopen the original model and reconcile whether the 9-item difference is due to filtered, dismissed, duplicate, or differently scoped issues. Do not report either count as verified until that comparison is done.

## Reconciliation actions

- Obtain the original `ManualCodeReview.pdf`, validation/fix report, Microsoft Threat Modeling Tool model/export, and project brief.
- Confirm whether the expected manual-review total is ten findings and map its IDs to the two namespaces above.
- Identify the four findings outside lecture coverage from the course material; this cannot be inferred from the ZIP.
- Confirm the exact commit used for grading. Resolve the path-traversal prose/code/test conflict against that commit.
- Have the team document residual risk and remediation/acceptance rationale for the XSS and CSRF findings, plus any other confirmed unfixed issue.

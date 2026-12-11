# Testing Report: CyberRange CTF Platform

Secure Software Development final project, Member 5 (testing and CI).
Repository: https://github.com/Rowaiinaa/CyberRange
Tested revision: `main` at commit `2f2dcef`.

## 1. Scope

The code review produced ten findings. Eight of them are fixed and merged: F1 SQL injection in login, F2 SQL injection in search, F3 privilege escalation through the profile role field, F4 flag replay, F5 access control on the team activity API and on challenge flag data, F6 debug mode, F7 demo passwords printed on the login page, and F8 hardcoded SECRET_KEY.

This report covers the regression tests written for those eight fixes, the GitHub Actions workflow that runs them, and the result of an actual run.

Three findings from the risk assessment are not fixed in this submission: F-03 path traversal in the challenge file download, F-06 XSS, and F-09 missing CSRF protection. No regression test was written for them, because such a test would fail against the current code. They are listed in section 7.

## 2. Test framework and setup

The suite uses pytest 8.3.4, which is already pinned in `requirements.txt`, and Flask's built-in test client. No server is started, no browser is involved, and no test uses the network.

Each test runs against a throwaway SQLite database created inside a temporary directory. A fixture points the application's `DATABASE` and `UPLOAD_FOLDER` configuration at that directory, sets a fixed test `SECRET_KEY` and enables `TESTING`, so the committed `instance/cyberrange.sqlite` is never modified and no test depends on data left behind by another. The schema and the demo rows are created by the application's own `setup()` function on the first request, so the fixture only has to provide an empty file.

Authentication goes through the real `POST /login` route rather than writing to the session directly, which means every test also exercises the login path it depends on.

The tests live in one module, `tests/test_regression_findings.py`, and contain nine tests for eight findings. F5 has two tests because the fix closed two separate leaks: the team activity API and the challenge API.

## 3. Results

Command: `python -m pytest -v`, run on a clean virtual environment built from `requirements.txt`.

Result: **10 passed, 0 failed in 7.17 s**. That is the nine regression tests plus the pre-existing `tests/test_smoke.py`.

| Finding | Route or function under test | Regression test | What it asserts | Result |
|---|---|---|---|---|
| F1 SQL injection in login | `POST /login`, `login()` | `test_f1_login_rejects_sql_injection` | A UNION payload that injects a fake admin row, and the classic `' OR '1'='1' --` tautology, both leave the client unauthenticated. A wrong password is still rejected. Valid credentials still log in and `/api/me` returns the right user. | PASSED |
| F2 SQL injection in search | `GET /search`, `search()` | `test_f2_search_rejects_sql_injection` | A UNION payload returns no rows at all, because the search term is now treated as literal text. Password hashes are not reachable through the query, a stray quote does not produce a 500, and a normal search for "Cookie" still finds the "Cookie Crumbs" challenge. | PASSED |
| F3 Privilege escalation via profile role | `POST /profile`, `profile()`; `GET /api/me`; `GET /manage` | `test_f3_profile_update_ignores_role` | Posting `role=admin` as the player maya leaves the stored role as `player`, `/manage` still returns 403, and the legitimate email change sent in the same request is applied. | PASSED |
| F4 Flag replay awards points repeatedly | `POST /submit/<id>`, `submit()`; `GET /leaderboard/<cid>` | `test_f4_replaying_a_flag_awards_points_once` | Submitting the correct flag twice records both attempts but creates exactly one solve row with 100 points, and the leaderboard shows 100 for the team, not 200. | PASSED |
| F5 Other teams' activity readable | `GET /api/team/<tid>/activity`, `api_team_activity()` | `test_f5_team_activity_api_is_restricted` | maya gets 403 for another team's activity and 200 for her own team. The response no longer includes the `submitted_flag` field. An admin keeps access to any team. | PASSED |
| F5 Flag data exposed in challenge API | `GET /api/challenge/<cid>`, `api_challenge()` | `test_f5_challenge_api_does_not_expose_flag_data` | The challenge JSON has no `flag_hash` field, and an unpublished challenge (id 3) returns 404 instead of its content. | PASSED |
| F6 Debug mode enabled | Module configuration and the `app.run()` call in `app.py` | `test_f6_debug_mode_is_off` | `app.debug` is False, and no `app.run(...)` call in `app.py` passes `debug=True`. | PASSED |
| F7 Demo passwords on the login page | `GET /login`, `login()` GET branch | `test_f7_login_page_does_not_show_demo_passwords` | None of the four demo passwords appear in the page, the "Demo:" block is gone, and the login form itself still renders. | PASSED |
| F8 Hardcoded SECRET_KEY | Module level configuration in `app.py` | `test_f8_secret_key_is_not_hardcoded` | The key is not the old literal. Two fresh processes generate two different keys of at least 32 characters, which proves the key is random and not merely a new constant. A key supplied through the `SECRET_KEY` environment variable is still honoured. | PASSED |

The full pytest output is included with this report as `pytest-run.txt`.

## 4. Confirming these are real regression tests

A test that passes both before and after a fix proves nothing. The same module was therefore also run against the original vulnerable starter, commit `4816abc`, which is the state of the project before any of the fixes were merged.

Result on the vulnerable code: **9 failed, 1 passed**.

All nine regression tests fail before the fixes and pass after them. The single test that passes in both runs is the pre-existing smoke test, which only checks that the login page returns 200. The failure messages name the behaviour that was missing, for example "SQL injection in /login created an authenticated session", "profile update escalated the role to admin", "replaying a correct flag created a second solve", and "login page still prints a demo password".

One detail worth recording: the password hashes in the running application use Werkzeug's current default scheme (`scrypt`), not `pbkdf2`. The tests do not depend on the scheme; F2 checks for either prefix, and the other tests never inspect a hash.

## 5. How to run the suite

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -v
```

The suite runs offline and takes about seven seconds. No server has to be started, and the committed database is left untouched. Running `pytest` without `-v` executes the same tests.

## 6. Continuous integration

`.github/workflows/tests.yml` runs on every push and every pull request. It checks out the repository, installs Python 3.12, installs the pinned dependencies from `requirements.txt` with the pip cache enabled, and runs `python -m pytest -v`. A failing test fails the job, so a pull request that breaks a fix cannot show a green check. The workflow declares read-only access to repository contents.

The repository already contained a minimal version of this workflow. The delivered file is the same job with the pip cache, a pinned interpreter version and explicit permissions added. Either version runs the suite; the delivered one can replace the existing file without other changes.

## 7. Findings that have no regression test

These three are open in the code, so a test written today would fail:

- **F-03 Path traversal in file download.** `/challenge-file/<path:filename>` joins the requested name onto the upload directory without normalising it, so `..` segments can reach files outside that directory.
- **F-06 XSS.** The search term is reflected into the page without escaping, and challenge descriptions are rendered with `|safe`.
- **F-09 Missing CSRF protection.** The state-changing forms (profile update, flag submission, team join, challenge creation) carry no anti-CSRF token.

When any of these is fixed, a test can be added to the same module following the pattern used for F1 to F8: assert the attack fails and assert the normal feature still works.

## 8. Limits of this suite

- The tests cover the fixed behaviour of the eight findings and the authentication path they use. They do not cover every route in the application; the existing smoke test remains the only check on the rest of the interface.
- The F8 test starts two short Python processes to show that the key differs per process. This adds about a second to the run.
- A few assertions depend on the current HTML structure (the leaderboard row and the login form field names). A template redesign would mean updating those assertions, not the security behaviour they check.

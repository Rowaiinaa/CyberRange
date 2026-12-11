# Testing Report: CyberRange CTF Platform

Secure Software Development final project, Member 5 (testing and CI).
Repository: https://github.com/Rowaiinaa/CyberRange
Tested revision: `main` at commit `93c5ab8`.

## 1. Scope

The code review produced ten findings. Eight are fixed and merged: F1 SQL injection in login, F2 SQL injection in search, F3 privilege escalation through the profile role field, F4 flag replay, F5 access control on the team activity API and on challenge flag data, F6 debug mode, F7 demo passwords printed on the login page, and F8 hardcoded SECRET_KEY.

This report covers the regression suite in `tests/test_regression.py`, the fixtures in `tests/conftest.py`, the GitHub Actions workflows that run them, and the result of an actual run on a fresh clone.

Three findings from the risk assessment are not fixed in the code: F-03 path traversal in the challenge file download, F-06 XSS, and F-09 missing CSRF protection. They have no regression test, because a test that asserts the fixed behaviour would fail against the current code. Section 5 explains what that leaves uncovered.

## 2. Test framework and setup

The suite uses pytest 8.3.4, which is pinned in `requirements.txt`, and Flask's built-in test client. No server is started, no browser is involved, and no test uses the network.

`tests/conftest.py` does three things:

- it puts the project root on `sys.path`, so `from app import app` resolves when pytest is started from the repository root;
- the `client` fixture points `app.config["DATABASE"]` at a new SQLite file inside pytest's `tmp_path` for each test, sets `TESTING=True`, `PROPAGATE_EXCEPTIONS=False` and a fixed test `SECRET_KEY`, and restores the previous values afterwards. The committed `instance/cyberrange.sqlite` is never opened, and no test depends on data left by another. The schema and the demo rows are created by the application's own `setup()` on the first request;
- the `login` fixture signs in through the real `POST /login` route with the demo credentials, so every authenticated test also exercises the login path.

`PROPAGATE_EXCEPTIONS=False` matters: a crash inside a route returns a 500 response instead of raising into the test, which is how several injection tests detect the problem.

The repository root also contains an empty `conftest.py`. It only marks the project root for pytest; the import path is handled explicitly in `tests/conftest.py`.

`tests/test_regression.py` holds 27 test functions. Two of them are parametrized with three payloads each, so pytest collects 31 tests from that file. `tests/test_smoke.py` adds one more, for a total of 32.

Of the 31 in the regression module, 20 assert a fixed finding (from 16 functions) and 11 assert that normal behaviour still works.

## 3. Result of the run

A fresh clone of `main` at `93c5ab8`, a fresh virtual environment built from `requirements.txt`, and:

```
python -m pytest -q
................................                                         [100%]
32 passed in 24.86s
```

32 collected, 32 passed, 0 failed, 0 skipped, on Python 3.10.12 with pytest 8.3.4. The suite runs offline and takes about 25 seconds.

### 3.1 What each security test asserts

| Finding | Test | What it asserts |
|---|---|---|
| F1 login SQL injection | `test_f1_login_sql_injection_is_not_possible[a']`, `[' OR '1'='1]`, `[admin'--]` | Each payload is posted as the username with a wrong password. The response is 200 with "Invalid credentials" and no `user_id` in the session. |
| F2 search SQL injection | `test_f2_search_quote_does_not_crash[a']`, `[x' --]`, `[%']` | A quote in the search term returns 200 instead of a server error. |
| F2 | `test_f2_search_injection_does_not_return_extra_rows` | `zzz' OR 1=1 --` returns 200 with no challenge links, so the injected condition cannot match every row. |
| F3 privilege escalation | `test_f3_player_cannot_make_themselves_admin` | The player omar gets 403 from `/manage`, posts `role=admin` to `/profile`, still gets 403, and the stored role is still `player`. |
| F3 | `test_f3_profile_page_has_no_role_field` | The profile form no longer offers a role input. |
| F4 flag replay | `test_f4_same_flag_scores_only_once` | The correct flag submitted twice shows "already solved" the second time, creates one solve row, and the team total stays at 100. |
| F5 team activity | `test_f5_other_team_activity_is_forbidden` | A member of team 2 gets 403 for team 1's activity API. |
| F5 | `test_f5_own_team_and_admin_can_read_activity` | A member gets 200 for their own team and an admin gets 200 for any team, so the fix did not over-restrict. |
| F5 | `test_f5_activity_does_not_leak_submitted_flags` | The activity JSON has no `submitted_flag` field. |
| F5 challenge API | `test_f5_challenge_api_hides_flag_hash_and_unpublished` | `/api/challenge/1` returns no `flag_hash` and no `file_name`, and the unpublished challenge 3 returns 404. |
| F6 debug mode | `test_f6_debug_mode_is_off` | `app.debug` is False, and the text `debug=True` does not appear in `app.py` with whitespace removed. |
| F6 | `test_f6_debug_console_is_not_exposed` | `/console` returns 404. |
| F7 demo passwords | `test_f7_login_page_does_not_show_demo_passwords` | The login page contains none of the four demo passwords and no "Demo:" block. |
| F8 SECRET_KEY | `test_f8_secret_key_is_not_hardcoded` | Two fresh processes produce two different keys, neither is the old literal, and the key is at least 32 characters. |
| F8 | `test_f8_secret_key_comes_from_environment_when_set` | A key supplied through the `SECRET_KEY` environment variable is the key the app uses. |
| F8 | `test_f8_session_cookie_is_httponly_and_samesite` | The session cookie carries `HttpOnly` and `SameSite=Lax`. |

### 3.2 What the behaviour tests assert

Eleven tests check that the fixes did not break the application: a valid login redirects to the dashboard, a wrong password is rejected, login by email still works, `/dashboard` and `/api/me` require a session, a normal search finds "Cookie Crumbs", the first correct flag awards 100 points, a wrong flag awards nothing, two different teams can each solve the same challenge, a profile email update is stored, admin and author can open `/manage`, and a player can open the challenge API.

## 4. The same suite against the unfixed code

A regression test only proves something if it fails before the fix. The same test files were copied onto the original vulnerable starter, commit `4816abc`, and run:

```
14 failed, 18 passed in 25.63s
```

The 14 failures cover all eight findings: one F1 case, three F2 cases, both F3 tests, the F4 test, three F5 tests, one F6 test, the F7 test, and two F8 tests.

Six security tests pass on the vulnerable code as well, and that is expected:

- two F1 payloads. The vulnerable login builds the query by string formatting, but it still verifies the password with `check_password_hash`, so a tautology alone does not authenticate. The `a'` payload does fail, because it makes the query invalid and the request returns 500.
- one F2 payload (`x' --`), which produces valid SQL and therefore no error.
- F5 own team and admin access, because the vulnerable code returned data to everyone.
- F6 `/console` 404, because the route never existed.
- F8 the environment override, because the vulnerable code already read `SECRET_KEY` from the environment before falling back to the hardcoded value.

## 5. What the suite does not cover

- **F-03 path traversal** in `/challenge-file/<path:filename>`. The route joins the requested name onto the upload directory without normalisation. It is still open, so a test asserting the fixed behaviour would fail.
- **F-06 XSS.** The search term is reflected into the page unescaped and challenge descriptions render with `|safe`. Still open.
- **F-09 CSRF.** No state-changing form carries an anti-CSRF token. Still open.

Routes with no test at all: `/register`, `/team/join`, `/team/<id>`, `/competition/<id>`, `/challenge/<id>`, `/leaderboard/<cid>`, `/manage/new`, `/manage/announcement`, and the file download route. The tests also do not exercise concurrency: the flag replay test submits the same flag twice in sequence, not in parallel.

The tests run against the Flask test client, not a live server, so deployment-level settings such as proxy headers, TLS and cookie `Secure` flags are outside their reach.

## 6. How to run the suite

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -q
```

`pytest -v` lists each test. No server needs to be started and the committed database is not modified.

## 7. Continuous integration

`.github/workflows/tests.yml` runs on every push and every pull request. It checks out the repository, sets up Python 3.12, installs `requirements.txt` and runs `pytest -q`. A failing test fails the check. On the tested revision, `93c5ab8`, the workflow completed successfully, and it also passed on the pull request that introduced the suite.

`.github/workflows/security-review.yml` is the second workflow. It runs on pull request events (opened, synchronize, reopened, ready_for_review), runs the security review agent in `security_agent/`, writes the report into the job summary and uploads `security_reports/` as an artifact. It completed successfully on the pull request that added it. It does not run on pushes to `main`, by design, because it reviews a change rather than a snapshot. Both workflows declare `contents: read` for the review job and never write to the repository.

## 8. Limits

- The suite covers the fixed behaviour of the eight findings and the paths those tests touch. It is not a full test suite for the application.
- Tests depend on the current templates in a few places: the login form fields, the flash messages ("Invalid credentials", "already solved", "Points added", "Incorrect flag"), and the JSON field names of the two APIs. A redesign would need those assertions updated, not the security behaviour they check.
- The F8 tests start short Python processes to read the key from a fresh interpreter, which adds a few seconds to the run.
- There is no coverage measurement configured, so the "what is not covered" list above comes from reading the routes, not from a coverage report.

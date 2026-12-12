# Testing Report: CyberRange CTF Platform

Secure Software Development final project, Member 5 (testing and CI).
Repository: https://github.com/Rowaiinaa/CyberRange
Tested revision: `main` at commit `172d368`.

## 1. Scope

The code review produced ten findings, F-01 to F-10. All ten are fixed and merged on `main`:

| Finding | Fix merged in |
|---|---|
| F-01 SQL injection in login, F-02 SQL injection in search | PR #1 |
| F-04 role change through the profile form | PR #2 |
| F-07 duplicate flag submissions | PR #3 |
| F-05 team and challenge API access control | PR #4 |
| F-08 debug mode and default secret key, F-10 demo passwords on the login page | PR #5 |
| F-03 path traversal in the challenge file download | PR #10 (issue #9) |
| F-06 cross-site scripting | PR #13 (issue #12) |
| F-09 missing CSRF protection | PR #15 (issue #14) |

This report covers the three test files in `tests/`, the fixtures in `tests/conftest.py`, the two GitHub Actions workflows, and the result of an actual run on a fresh clone of `172d368`.

**A note on finding numbers.** The code review numbers all ten findings F-01 to F-10. The Validation report numbers eight of them F1 to F8 and does not cover F-03, F-06 or F-09. The test function names follow neither scheme consistently: `test_f1` through `test_f8` in `tests/test_regression.py` follow the Validation numbering, while `test_f03` and `test_f06` follow the code-review numbering. So `test_f3_*` tests F-04 (role change) and `test_f03_*` tests F-03 (path traversal). The table in 3.1 gives the full mapping. The docstring at the top of `tests/test_regression.py` ("Finding IDs (F1..F8) match the Security Validation and Fixes report") is true of the first block of tests and not of the two blocks added later.

## 2. Test framework and setup

The suite uses pytest 8.3.4, pinned in `requirements.txt` together with Flask 3.1.0 and Werkzeug 3.1.3, and Flask's built-in test client. No server is started, no browser is involved, and no test uses the network.

`tests/conftest.py` does four things:

- it puts the project root on `sys.path`, so `from app import app` resolves when pytest is started from the repository root;
- the `client` fixture points `app.config["DATABASE"]` at a new SQLite file inside pytest's `tmp_path` for each test, sets `TESTING=True`, `PROPAGATE_EXCEPTIONS=False` and a fixed test `SECRET_KEY`, and restores the previous values afterwards. The committed `instance/cyberrange.sqlite` is never opened, and no test depends on data left by another. The schema and the demo rows are created by the application's own `setup()` on the first request;
- `post_with_csrf(client, path, data=...)` reads a page, extracts the hidden `csrf_token` field, and posts the form with that token. Every POST in the suite goes through it, so each state-changing test also exercises the CSRF check added in PR #15;
- the `login` fixture signs in through the real `POST /login` route with the demo credentials (through `post_with_csrf`) and asserts the redirect to `/dashboard`, so every authenticated test also exercises the login path.

`PROPAGATE_EXCEPTIONS=False` matters: a crash inside a route returns a 500 response instead of raising into the test, which is how the injection tests detect the problem.

`tests/test_csrf.py` keeps its own fixtures instead of using the ones above. It monkeypatches `DATABASE` and `UPLOAD_FOLDER` to `tmp_path`, reads the token with a regex over the rendered page, and has a local `login()` helper that returns the post-login token. It posts directly, without `post_with_csrf`, so it can send a request with no token at all.

The repository root also contains an empty `conftest.py`. It only marks the project root for pytest; the import path is handled explicitly in `tests/conftest.py`.

The suite is 75 tests collected from 66 test functions:

| File | Functions | Tests collected | What it covers |
|---|---|---|---|
| `tests/test_regression.py` | 39 | 43 | F-01 to F-08, F-03, F-06, and 11 behaviour tests |
| `tests/test_csrf.py` | 26 | 31 | F-09 |
| `tests/test_smoke.py` | 1 | 1 | the login page renders |

The difference between functions and tests comes from three parametrized functions: `test_f1_login_sql_injection_is_not_possible` (3 payloads), `test_f2_search_quote_does_not_crash` (3), `test_public_forms_contain_token` (2), `test_login_rejects_missing_or_bad_token` (3) and `test_other_unsafe_methods_checked` (3).

## 3. Result of the run

A fresh clone of `main` at `172d368`, a fresh virtual environment built from `requirements.txt`, and:

```
$ python -m pytest -q
........................................................................ [ 96%]
...                                                                      [100%]
75 passed in 50.66s
```

75 collected, 75 passed, 0 failed, 0 skipped, on Python 3.10.12 with pytest 8.3.4. The suite runs offline and takes about 51 seconds. The GitHub Actions workflow runs the same suite on Python 3.12; this run was on 3.10.12.

### 3.1 What each security test asserts

| Finding | Test | What it asserts |
|---|---|---|
| F-01 login SQL injection | `test_f1_login_sql_injection_is_not_possible[a']`, `[' OR '1'='1]`, `[admin'--]` | Each payload is posted as the username with a wrong password. The response is 200 with "Invalid credentials" and no `user_id` in the session. |
| F-02 search SQL injection | `test_f2_search_quote_does_not_crash[a']`, `[x' --]`, `[%']` | A quote in the search term returns 200 instead of a server error. |
| F-02 | `test_f2_search_injection_does_not_return_extra_rows` | `zzz' OR 1=1 --` returns 200 with no challenge links, so the injected condition cannot match every row. |
| F-04 role change (named `test_f3_*`) | `test_f3_player_cannot_make_themselves_admin` | The player omar gets 403 from `/manage`, posts `role=admin` to `/profile`, still gets 403, and the stored role is still `player`. |
| F-04 | `test_f3_profile_page_has_no_role_field` | The profile form no longer offers a role input. |
| F-07 flag replay (named `test_f4_*`) | `test_f4_same_flag_scores_only_once` | The correct flag submitted twice shows "already solved" the second time, leaves one solve row, and the team total stays at 100. |
| F-05 team activity (named `test_f5_*`) | `test_f5_other_team_activity_is_forbidden` | A member of team 2 gets 403 for team 1's activity API. |
| F-05 | `test_f5_own_team_and_admin_can_read_activity` | A member gets 200 for their own team and an admin gets 200 for any team, so the fix did not over-restrict. |
| F-05 | `test_f5_activity_does_not_leak_submitted_flags` | The activity JSON has no `submitted_flag` field. |
| F-05 challenge API | `test_f5_challenge_api_hides_flag_hash_and_unpublished` | `/api/challenge/1` returns no `flag_hash` and no `file_name`, and the unpublished challenge 3 returns 404. |
| F-08 debug mode (named `test_f6_*`) | `test_f6_debug_mode_is_off` | `app.debug` is False, and the text `debug=True` does not appear in `app.py` with whitespace removed. |
| F-08 | `test_f6_debug_console_is_not_exposed` | `/console` returns 404. |
| F-10 demo passwords (named `test_f7_*`) | `test_f7_login_page_does_not_show_demo_passwords` | The login page contains none of the four demo passwords and no "Demo:" block. |
| F-08 SECRET_KEY (named `test_f8_*`) | `test_f8_secret_key_is_not_hardcoded` | Two fresh interpreter processes produce two different keys, neither is the old literal, and the key is at least 32 characters. |
| F-08 | `test_f8_secret_key_comes_from_environment_when_set` | A key supplied through the `SECRET_KEY` environment variable is the key the app uses. |
| F-08 | `test_f8_session_cookie_is_httponly_and_samesite` | The session cookie carries `HttpOnly` and `SameSite=Lax`. |
| F-03 path traversal | `test_f03_download_cannot_escape_upload_folder` | With `UPLOAD_FOLDER` pointed at a temporary directory that has a `secret.txt` beside it, both `/challenge-file/..%2fsecret.txt` and `/challenge-file/../secret.txt` return 404. |
| F-03 | `test_f03_normal_download_still_works` | A file inside the upload folder still downloads with its bytes, so the fix did not break the route. |
| F-03 upload side | `test_f03_upload_filename_is_sanitised` | Uploading a challenge file named `../evil.txt` writes `evil.txt` inside the upload folder and nothing outside it. |
| F-06 XSS | `test_f06_search_input_is_escaped` | Searching for `<script>alert(1)</script>` returns the escaped form and not the raw tag. |
| F-06 | `test_f06_search_cannot_break_out_of_attribute` | `'><img src=x onerror=alert(1)>` does not produce an `<img` tag, so the reflected value cannot leave the `value` attribute. |
| F-06 | `test_f06_search_does_not_evaluate_template_syntax` | `{{1234*5}}` is returned literally and `6170` is not evaluated. |
| F-06 | `test_f06_announcement_is_escaped_on_dashboard` | An announcement posted by the author account renders escaped on the dashboard. |
| F-06 | `test_f06_announcement_template_syntax_is_not_evaluated` | `{{1234*5}}` and `{{config}}` in an announcement are rendered literally, and `SECRET_KEY` never appears in the page. |
| F-06 | `test_f06_challenge_description_is_escaped` | A challenge description and title containing script and markup render escaped on `/challenge/<id>`, `/competition/1`, `/manage` and `/search`. |
| F-06 | `test_f06_challenge_description_template_syntax_is_not_evaluated` | `{{1234*5}}` in a description is rendered literally. |
| F-06 | `test_f06_team_name_is_escaped` | A team name set to a script tag renders escaped on `/team/1` and `/leaderboard/1`. |
| F-06 | `test_f06_pages_still_show_normal_content` | The dashboard, competition, leaderboard, team and challenge pages still show their normal text, so escaping did not strip legitimate content. |

### 3.2 What the behaviour tests assert

Eleven tests in `tests/test_regression.py` check that the fixes did not break the application: a valid login redirects to the dashboard, a wrong password is rejected, login by email still works, `/dashboard` and `/api/me` require a session, a normal search finds "Cookie Crumbs", the first correct flag awards 100 points, a wrong flag awards nothing, two different teams can each solve the same challenge, a profile email update is stored, admin and author can open `/manage`, and a player can open the challenge API.

### 3.3 What the CSRF tests assert

`tests/test_csrf.py` holds 31 tests in 26 functions and covers F-09 from five directions:

- **token presence**: `/login` and `/register` carry a token, every POST form on `/profile`, `/challenge/1`, `/manage/new`, `/login` and `/register` contains the hidden field, GET-only pages do not, and the token is stable within one session;
- **rejection**: a missing, empty or wrong token on `/login` returns 400, as does a POST with no session at all; forged POSTs to `/register`, `/profile`, `/submit/1`, `/team/join`, `/manage/announcement` and `/manage/new` return 400 and are shown to change nothing in the database; PUT, PATCH and DELETE to `/profile` are refused;
- **acceptance**: a valid token in the form, in the `X-CSRFToken` header, and in a multipart upload is accepted, so the protection does not block legitimate use;
- **session binding and rotation**: a token minted for another session is rejected, the token rotates on login and on register, and a pre-login token is no longer accepted afterwards;
- **coverage of the rest of the app**: `GET /logout` is not allowed (405), a forged POST to `/logout` keeps the session, a POST with the token clears it, GET pages need no token, tokens are long and random, and no token is reflected into a URL.

## 4. The same suite against the unfixed code

A regression test only proves something if it fails before the fix. The same test files were copied onto the original vulnerable starter, commit `4816abc`, and run:

```
71 failed, 4 passed in 45.58s
```

That number needs reading carefully, because most of those failures are not the vulnerability. The current suite shares one CSRF-aware POST helper, and the starter issues no token at all, so any test that signs in or posts stops at `tests/conftest.py` line 28 with "CSRF token missing from form". Of the 71 failures:

- 37 stop at that helper in `tests/conftest.py`;
- 26 stop at `tests/test_csrf.py`'s own `token_from()` helper, for the same reason;
- 5 fail because a forged POST is accepted with a 302 instead of being refused with a 400, which is F-09 itself;
- 3 fail because of the vulnerability each targets: F-10 (the login page shows `AdminPass` and the other demo passwords), F-08 debug mode (`debug=True` is still in `app.py`), and F-08 SECRET_KEY (the key is still `cyberrange-dev-secret-change-me`).

The four tests that pass on the starter are `test_f6_debug_console_is_not_exposed` (the `/console` route never existed), `test_f8_secret_key_comes_from_environment_when_set` (the starter already read `SECRET_KEY` from the environment before falling back to the literal), `test_pages_require_login`, and `test_smoke.py::test_login_page_loads`. All four pass for reasons that have nothing to do with a fix.

So the suite as it stands is not a clean before-and-after oracle for each finding: only 8 of the 71 failures are caused by the vulnerability being tested. That is a property of the shared helper, not of the fixes.

To get direct evidence that the three later fixes change behaviour, the vulnerable revision `93c5ab8` (the last commit before F-03 and F-06 were merged) was loaded with the same test client and probed directly, with the session set by hand so no login form and no token were involved:

| Request | At `93c5ab8` | At `172d368` |
|---|---|---|
| `GET /challenge-file/..%2fsecret.txt` with a `secret.txt` beside the upload folder | 200, body `TOP SECRET` | 404 |
| `GET /challenge-file/../secret.txt` | 200, body `TOP SECRET` | 404 |
| `GET /challenge-file/ok.txt` (normal file) | 200, `hello` | 200, `hello` |
| `GET /search?q=<script>alert(1)</script>` | raw `<script>alert(1)</script>` in the page | escaped |
| `GET /challenge/1` after storing `<script>alert(2)</script>` as the description | raw script in the page | escaped |

`tests/test_csrf.py` on the pre-CSRF tree `729be2d` gives `31 failed in 20.18s`: 26 stop at the token helper, and 5 fail on the vulnerability itself with `302 == 400`, namely `test_login_rejects_missing_or_bad_token` (all three payloads), `test_register_forged_creates_no_user` and `test_post_without_any_session_rejected`.

## 5. What the suite does not cover

- **The F-03 and F-06 tests cannot run on the pre-CSRF code.** They sign in through `post_with_csrf`, so against any revision before PR #15 they fail at the helper rather than at the vulnerability. They are regression tests for the current tree, and the before-and-after evidence for F-03 and F-06 is the direct probe in section 4, not a failing test.
- **Concurrency in flag replay.** `test_f4_same_flag_scores_only_once` submits the same flag twice in sequence. The fix checks for an existing solve and then inserts, inside one request, so two simultaneous requests could still both pass the check. The `solves` table has no unique constraint on `(team_id, challenge_id)`, which is the fix the code review suggested.
- **Routes with no test at all**: the `/` index redirect, and the success path of `/team/join` (the CSRF suite only checks that a forged join is refused).
- **Fields not exercised**: the challenge hint, the announcement title on pages other than the dashboard, and the upload path beyond filename sanitisation (no test for file size, content type, or overwriting an existing file).
- **Deployment-level settings**: the tests run against the Flask test client, not a live server, so proxy headers, TLS, and the cookie `Secure` flag are outside their reach. There is also no test for login rate limiting, because the application has none.
- **No coverage measurement.** The list above comes from reading the routes, not from a coverage report.

## 6. How to run the suite

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q
```

`python -m pytest -v` lists each test. No server needs to be started and the committed database is not modified.

## 7. Continuous integration

`.github/workflows/tests.yml` runs on every push and every pull request. It checks out the repository, sets up Python 3.12, installs `requirements.txt` and runs `python -m pytest -q`. A failing test fails the check. On `172d368` the workflow ran on the push to `main` (run 63) and completed successfully. Both workflows declare `permissions: contents: read` and never write to the repository.

`.github/workflows/security-review.yml` is the second workflow. It runs on pull request events only: `opened`, `synchronize`, `reopened` and `ready_for_review`. It checks out with full history, installs `security_agent/requirements.txt`, runs `python -m security_agent.cli` against the pull request's base and head SHAs, writes the report into the job summary, and uploads `security_reports/` as an artifact kept for 30 days. A `concurrency` group keyed on the pull request number cancels superseded runs. On PR #15 it ran for each push to the branch and completed successfully.

## 8. Limits

- The suite covers the fixed behaviour of the ten findings and the paths those tests touch. It is not a full test suite for the application.
- Tests depend on the current templates in a few places: the login form field names, the flash messages ("Invalid credentials", "already solved", "Points added", "Incorrect flag"), and the JSON field names of the two APIs. A redesign would need those assertions updated, not the security behaviour they check.
- The F-08 tests start short Python processes to read the key from a fresh interpreter, which adds a few seconds to the run.
- The suite takes about 51 seconds on Python 3.10.12, most of it spent creating a fresh SQLite database per test.

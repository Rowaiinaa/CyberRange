# Security review: Fix CSRF (F-09)

Generated 2026-12-12T17:55:52Z by CyberRange Security Review Agent v1.0.0.

- Repository: `https://github.com/Rowaiinaa/CyberRange`
- Base: `729be2d70baed21d9bafb9d83876a17f43d6d552` (729be2d70bae)
- Head: `67bd3a1071fd7ee1df88814f208e0088f96ae806` (67bd3a1071fd)
- Pull request: #15

This review covers only the files and lines changed between base and head. It is a first pass for a human reviewer, not a replacement for one, and the agent has not modified any code.

## Summary

| Severity | Findings |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 6 |
| Low | 0 |
| Info | 34 |
| **Total** | **40** |

40 finding(s) in this change: 0 confirmed by code context, 0 likely false positive, 0 suppressed by an approved false-positive record, 73 not reported because they are outside the diff.

## Scope

- Files reviewed: 4 (app.py, tests/conftest.py, tests/test_csrf.py, tests/test_regression.py)
- Added lines reviewed: 288
- Findings outside the diff and therefore not reported: 73

## Findings

### CR-001 Hardcoded secret in source in module scope (Medium, Low confidence)

- **File and lines:** `tests/test_csrf.py:74`
- **Security category / STRIDE:** Hardcoded secret in source / Spoofing
- **Why this STRIDE category:** A secret that lives in the repository is known to everyone with read access to the code. If it signs sessions, the attacker can mint a valid session for another user, which is Spoofing of that user's identity.
- **Validation verdict:** needs_review - A credential-like name is assigned a non-literal value.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:74 `@pytest.mark.parametrize("data", [{}, {"csrf_token": ""}, {"csrf_token": "wrong"}])`
- **Potential impact:** Anyone with the source can forge a session cookie or reuse the credential, which defeats authentication for every account.
- **Recommended remediation:** Load the secret from the environment or a secret store at start up and fail closed when it is missing. Rotate the exposed value.
- **Scanner evidence:** bandit `B105` (LOW): Possible hardcoded password: ''
- **Human-review status:** Needs human review
- **Fingerprint:** `998038c75a21e8f9`

### CR-002 Hardcoded secret in source in test_register_forged_creates_no_user() (Medium, Low confidence)

- **File and lines:** `tests/test_csrf.py:88`
- **Security category / STRIDE:** Hardcoded secret in source / Spoofing
- **Why this STRIDE category:** A secret that lives in the repository is known to everyone with read access to the code. If it signs sessions, the attacker can mint a valid session for another user, which is Spoofing of that user's identity.
- **Validation verdict:** needs_review - A credential-like name is assigned a non-literal value.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:88 `r = client.post("/register", data={"username": "evilbob", "email": "e@e", "password": "longpassword"})`
  - enclosing function test_register_forged_creates_no_user() spans lines 86-90
- **Potential impact:** Anyone with the source can forge a session cookie or reuse the credential, which defeats authentication for every account.
- **Recommended remediation:** Load the secret from the environment or a secret store at start up and fail closed when it is missing. Rotate the exposed value.
- **Scanner evidence:** bandit `B105` (LOW): Possible hardcoded password: 'longpassword'; bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** Needs human review
- **Fingerprint:** `7ba194dda1fa2708`

### CR-003 Hardcoded secret in source in test_token_rotates_on_register() (Medium, Low confidence)

- **File and lines:** `tests/test_csrf.py:182`
- **Security category / STRIDE:** Hardcoded secret in source / Spoofing
- **Why this STRIDE category:** A secret that lives in the repository is known to everyone with read access to the code. If it signs sessions, the attacker can mint a valid session for another user, which is Spoofing of that user's identity.
- **Validation verdict:** needs_review - A credential-like name is assigned a non-literal value.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:182 `r = client.post("/register", data={"username": "newuser", "email": "n@n", "password": "longpassword", "csrf_token": pre})`
  - enclosing function test_token_rotates_on_register() spans lines 180-184
- **Potential impact:** Anyone with the source can forge a session cookie or reuse the credential, which defeats authentication for every account.
- **Recommended remediation:** Load the secret from the environment or a secret store at start up and fail closed when it is missing. Rotate the exposed value.
- **Scanner evidence:** bandit `B105` (LOW): Possible hardcoded password: 'longpassword'; bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** Needs human review
- **Fingerprint:** `9184fda69bc35aac`

### CR-004 Hardcoded secret in source in test_f1_login_sql_injection_is_not_possible() (Medium, Low confidence)

- **File and lines:** `tests/test_regression.py:38`
- **Security category / STRIDE:** Hardcoded secret in source / Spoofing
- **Why this STRIDE category:** A secret that lives in the repository is known to everyone with read access to the code. If it signs sessions, the attacker can mint a valid session for another user, which is Spoofing of that user's identity.
- **Validation verdict:** needs_review - A credential-like name is assigned a non-literal value.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_regression.py:38 `r = post_with_csrf(client, "/login", data={"identity": payload, "password": "wrong"})`
  - enclosing function test_f1_login_sql_injection_is_not_possible() spans lines 37-42
- **Potential impact:** Anyone with the source can forge a session cookie or reuse the credential, which defeats authentication for every account.
- **Recommended remediation:** Load the secret from the environment or a secret store at start up and fail closed when it is missing. Rotate the exposed value.
- **Scanner evidence:** bandit `B105` (LOW): Possible hardcoded password: 'wrong'; bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** Needs human review
- **Fingerprint:** `8db7295adba904c6`

### CR-005 Hardcoded secret in source in test_wrong_password_is_rejected() (Medium, Low confidence)

- **File and lines:** `tests/test_regression.py:166`
- **Security category / STRIDE:** Hardcoded secret in source / Spoofing
- **Why this STRIDE category:** A secret that lives in the repository is known to everyone with read access to the code. If it signs sessions, the attacker can mint a valid session for another user, which is Spoofing of that user's identity.
- **Validation verdict:** needs_review - A credential-like name is assigned a non-literal value.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_regression.py:166 `r = post_with_csrf(client, "/login", data={"identity": "maya", "password": "nope"})`
  - enclosing function test_wrong_password_is_rejected() spans lines 165-167
- **Potential impact:** Anyone with the source can forge a session cookie or reuse the credential, which defeats authentication for every account.
- **Recommended remediation:** Load the secret from the environment or a secret store at start up and fail closed when it is missing. Rotate the exposed value.
- **Scanner evidence:** bandit `B105` (LOW): Possible hardcoded password: 'nope'; bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** Needs human review
- **Fingerprint:** `be0fe11abadb241a`

### CR-006 Hardcoded secret in source in test_login_by_email_still_works() (Medium, Low confidence)

- **File and lines:** `tests/test_regression.py:171`
- **Security category / STRIDE:** Hardcoded secret in source / Spoofing
- **Why this STRIDE category:** A secret that lives in the repository is known to everyone with read access to the code. If it signs sessions, the attacker can mint a valid session for another user, which is Spoofing of that user's identity.
- **Validation verdict:** needs_review - A credential-like name is assigned a non-literal value.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_regression.py:171 `r = post_with_csrf(client, "/login", data={"identity": "maya@cyberrange.local", "password": "MayaPass!2026"})`
  - enclosing function test_login_by_email_still_works() spans lines 170-172
- **Potential impact:** Anyone with the source can forge a session cookie or reuse the credential, which defeats authentication for every account.
- **Recommended remediation:** Load the secret from the environment or a secret store at start up and fail closed when it is missing. Rotate the exposed value.
- **Scanner evidence:** bandit `B105` (LOW): Possible hardcoded password: 'MayaPass!2026'; bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** Needs human review
- **Fingerprint:** `176a3f1d4bb8a2dd`

### CR-007 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/conftest.py:26`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/conftest.py:26 `assert page.status_code == 200`
  - enclosing function post_with_csrf() spans lines 22-29
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `c9ace91b5fdc93bc`

### CR-008 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/conftest.py:65`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/conftest.py:65 `assert response.status_code == 302 and response.headers["Location"].endswith("/dashboard")`
  - enclosing function _login() spans lines 59-66
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `48b4aa2806cf3aed`

### CR-009 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:27`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:27 `assert m, "no csrf_token field found in page"`
  - enclosing function token_from() spans lines 25-28
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `8c60b76c7ea4383a`

### CR-010 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:34`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:34 `assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")`
  - enclosing function login() spans lines 31-35
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `50689fb23e272fa6`

### CR-011 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:49`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:49 `assert token_from(client.get(path))`
  - enclosing function test_public_forms_contain_token() spans lines 48-49
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `fbbc3e423882795c`

### CR-012 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:58`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:58 `assert 'name="csrf_token"' in form, f"{path}: POST form without token"`
  - enclosing function test_every_post_form_has_token() spans lines 52-58
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `fd510f84f263bfff`

### CR-013 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:64`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:64 `assert "csrf_token" not in html.split("<nav>")[0] + html.split("</nav>")[1]`
  - enclosing function test_get_forms_do_not_get_token() spans lines 61-64
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `f9bec5f52fee47e0`

### CR-014 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:70`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:70 `assert t1 == t2`
  - enclosing function test_token_stable_within_session() spans lines 67-70
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `722a0314763639cb`

### CR-015 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:78`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:78 `assert r.status_code == 400`
  - enclosing function test_login_rejects_missing_or_bad_token() spans lines 75-78
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `1fff67f7040fe507`

### CR-016 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:83`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:83 `assert r.status_code == 400`
  - enclosing function test_post_without_any_session_rejected() spans lines 81-83
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `1fff67f7040fe507`

### CR-017 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:96`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:96 `assert client.post("/profile", data={"email": "pwned@evil.com"}).status_code == 400`
  - enclosing function test_profile_forged_does_not_change_email() spans lines 93-97
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `0968aea18ad19cb1`

### CR-018 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:103`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:103 `assert r.status_code == 400`
  - enclosing function test_submit_forged_creates_no_submission() spans lines 100-104
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `1fff67f7040fe507`

### CR-019 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:110`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:110 `assert r.status_code == 400`
  - enclosing function test_join_team_forged_rejected() spans lines 107-111
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `1fff67f7040fe507`

### CR-020 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:116`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:116 `assert client.post("/manage/announcement", data={"title": "x", "body": "y"}).status_code == 400`
  - enclosing function test_admin_actions_forged_rejected() spans lines 114-119
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `a5921059030ea3ce`

### CR-021 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:126`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:126 `assert r.status_code in (400, 405)`
  - enclosing function test_other_unsafe_methods_checked() spans lines 123-126
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `78a00df432da56b7`

### CR-022 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:133`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:133 `assert r.status_code == 302`
  - enclosing function test_valid_token_accepted_in_form() spans lines 130-134
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `523afaca4e8ea87b`

### CR-023 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:140`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:140 `assert r.status_code == 302`
  - enclosing function test_valid_token_accepted_in_header() spans lines 137-140
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `523afaca4e8ea87b`

### CR-024 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:145`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:145 `assert client.post("/submit/1", data={"flag": "flag{cookie_crumbs}", "csrf_token": t}).status_code == 302`
  - enclosing function test_valid_submit_with_token_works() spans lines 143-146
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `6ecd338b0165b7e3`

### CR-025 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:155`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:155 `assert r.status_code == 302`
  - enclosing function test_multipart_upload_accepts_token() spans lines 149-156
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `523afaca4e8ea87b`

### CR-026 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:165`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:165 `assert r.status_code == 400`
  - enclosing function test_token_from_other_session_rejected() spans lines 160-165
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `1fff67f7040fe507`

### CR-027 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:171`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:171 `assert pre != post`
  - enclosing function test_token_rotates_on_login() spans lines 168-171
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `59bfca7c4b7302df`

### CR-028 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:177`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:177 `assert client.post("/profile", data={"email": "a@a", "csrf_token": pre}).status_code == 400`
  - enclosing function test_old_token_invalid_after_login() spans lines 174-177
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `351a7474eb9f4144`

### CR-029 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:190`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:190 `assert client.get("/logout").status_code == 405`
  - enclosing function test_logout_get_not_allowed() spans lines 188-191
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `cc986591fa934404`

### CR-030 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:196`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:196 `assert client.post("/logout").status_code == 400`
  - enclosing function test_logout_forged_post_keeps_session() spans lines 194-197
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `081702bf680f097b`

### CR-031 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:202`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:202 `assert client.post("/logout", data={"csrf_token": t}).status_code == 302`
  - enclosing function test_logout_with_token_clears_session() spans lines 200-204
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `169c36b3988e057b`

### CR-032 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:211`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:211 `assert client.get(path).status_code == 200`
  - enclosing function test_get_requests_need_no_token() spans lines 208-211
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `a9e296706434ac94`

### CR-033 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:216`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:216 `assert len(tokens) == 5 and all(len(t) >= 32 for t in tokens)`
  - enclosing function test_token_is_long_and_random() spans lines 214-216
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `930ab9377bf3062f`

### CR-034 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_csrf.py:222`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_csrf.py:222 `assert "csrf_token=" not in r.get_data(as_text=True)`
  - enclosing function test_token_not_reflected_in_urls() spans lines 219-222
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `7659873236441be8`

### CR-035 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_regression.py:61`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_regression.py:61 `assert client.get("/manage").status_code == 403`
  - enclosing function test_f3_player_cannot_make_themselves_admin() spans lines 59-64
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `22358f20fc8a8a65`

### CR-036 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_regression.py:89`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_regression.py:89 `assert client.get("/api/team/1/activity").status_code == 200`
  - enclosing function test_f5_own_team_and_admin_can_read_activity() spans lines 87-92
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `d9c96db3d13b296e`

### CR-037 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_regression.py:92`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_regression.py:92 `assert client.get("/api/team/1/activity").status_code == 200`
  - enclosing function test_f5_own_team_and_admin_can_read_activity() spans lines 87-92
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `d9c96db3d13b296e`

### CR-038 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_regression.py:212`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_regression.py:212 `assert query("SELECT email FROM users WHERE username='omar'")[0][0] == "new@cyberrange.local"`
  - enclosing function test_profile_email_update_still_works() spans lines 209-212
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `31653ba415bc204c`

### CR-039 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_regression.py:217`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_regression.py:217 `assert client.get("/manage").status_code == 200`
  - enclosing function test_admin_and_author_can_open_manage() spans lines 215-220
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `172e683b094afed2`

### CR-040 Use of assert detected. The enclosed code will be removed when compiling to optimised byte code (Info, Low confidence)

- **File and lines:** `tests/test_regression.py:220`
- **Security category / STRIDE:** Informational scanner note / Not mapped
- **Why this STRIDE category:** This is a hygiene note rather than an exploitable weakness: no attacker-controlled data reaches a dangerous operation on the reported line, so there is no STRIDE category to assign.
- **Validation verdict:** informational - Scanner hygiene note; no attacker-controlled data reaches the reported line.
- **Confidence basis:** single scanner report without a confirmed data flow
- **Evidence:**
  - tests/test_regression.py:220 `assert client.get("/manage").status_code == 200`
  - enclosing function test_admin_and_author_can_open_manage() spans lines 215-220
- **Potential impact:** No direct security impact on its own.
- **Recommended remediation:** No action required; keep it visible for context.
- **Scanner evidence:** bandit `B101` (LOW): Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- **Human-review status:** No action required (informational)
- **Fingerprint:** `172e683b094afed2`

## What was and was not scanned

| Scanner | Status | Raw findings | Note |
|---|---|---|---|
| bandit | ok | 130 |  |
| semgrep | ok | 1 |  |
| pip-audit | ok | 13 |  |

Every requested scanner ran and nothing in the diff was skipped.

## Findings outside this PR's diff

The scanners also reported these lines, which this PR does not change. They are listed so the reviewer knows the diff view is narrow, not to widen the review.

- bandit `B106` at `tests/conftest.py:42`
- bandit `B404` at `tests/test_regression.py:10`
- bandit `B101` at `tests/test_regression.py:42`
- bandit `B101` at `tests/test_regression.py:49`
- bandit `B101` at `tests/test_regression.py:55`
- bandit `B101` at `tests/test_regression.py:56`
- bandit `B101` at `tests/test_regression.py:70`
- bandit `B101` at `tests/test_regression.py:77`
- bandit `B101` at `tests/test_regression.py:78`
- bandit `B101` at `tests/test_regression.py:79`
- bandit `B101` at `tests/test_regression.py:84`
- bandit `B101` at `tests/test_regression.py:99`
- bandit `B101` at `tests/test_regression.py:101`
- bandit `B101` at `tests/test_regression.py:107`
- bandit `B101` at `tests/test_regression.py:109`
- ... and 58 more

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
python -m security_agent.cli --repo . --base 729be2d70baed21d9bafb9d83876a17f43d6d552 --head 67bd3a1071fd7ee1df88814f208e0088f96ae806
```

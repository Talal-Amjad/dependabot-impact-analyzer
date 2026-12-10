# Code Security Audit — vuln_app (deliberately vulnerable demo)

**Analyzed:** working folder (not a pinned commit)  
**Result fingerprint:** `034218a11ee4`

_Run info (excluded when comparing runs): generated 2026-12-10 20:29 UTC · 8 files scanned · frameworks detected: Express/Fastify/Koa, FastAPI, React Router_

## 1. Executive summary

| Severity | Findings |
|---|---|
| 🔴 Critical | 2 |
| 🟠 High | 10 |
| 🟡 Medium | 12 |
| 🟢 Low | 1 |
| 🔵 Info | 1 |

**Backend API:** 12 endpoints found: **6 with authentication evidence**, **2 public** (login/health/webhook-style, verify they are meant to be open), **5 unprotected and not obviously public**.  
**Frontend:** 5 pages found: **2 guarded** (middleware / layout / route guard), 3 without a guard (2 of them look private).

**Fix first:**

- 🔴 **SEC-001**: Admin/internal endpoint has no authentication (`py_api/main.py:15`)
- 🔴 **SEC-002**: Admin/internal endpoint has no authentication (`server/app.js:15`)
- 🟠 **SEC-003**: Admin endpoint checks login but no role/permission (`py_api/main.py:12`)
- 🟠 **SEC-004**: Admin endpoint checks login but no role/permission (`server/app.js:14`)
- 🟠 **SEC-005**: Endpoint reachable without authentication (`server/app.js:16`)
- 🟠 **SEC-006**: No evidence of strong password hashing (`(repository)`)
- 🟠 **SEC-007**: JWT signing secret hard-coded (`server/app.js:9`)
- 🟠 **SEC-008**: Admin page guarded by login only (no role check) (`client/src/App.jsx:7`)

## 2. Backend API: who can call what

Authentication = a login/token/guard dependency was found on the route, on its router, or globally. **Role check** = an admin/role/permission requirement was found. These are static findings: confirm with the tests in section 5.

| Method | Path | Access | Evidence | Role check | Location |
|---|---|---|---|---|---|
| GET | `/admin/export` | ⚠️ NO AUTH FOUND | - | no | `py_api/main.py:15` |
| POST | `/webhooks/payments` | ⚠️ NO AUTH FOUND | - | no | `py_api/main.py:24` |
| DELETE | `/api/admin/users/:id` | ⚠️ NO AUTH FOUND | - | no | `server/app.js:15` |
| POST | `/api/orders` | ⚠️ NO AUTH FOUND | - | no | `server/app.js:16` |
| GET | `/api/report` | ⚠️ NO AUTH FOUND | - | no | `server/app.js:20` |
| POST | `/api/login` | 🌐 public (by name) | - | no | `server/app.js:8` |
| GET | `/me` | 🔒 requires auth | parameter type CurrentUser | no | `py_api/main.py:9` |
| GET | `/admin/stats` | 🔒 requires auth | parameter type CurrentUser | no | `py_api/main.py:12` |
| GET | `/admin/ok` | 🔒 requires auth | parameter type AdminUser | yes | `py_api/main.py:18` |
| GET | `/documents/{doc_id}` | 🔒 requires auth | parameter type CurrentUser | no | `py_api/main.py:21` |
| GET | `/api/users/:id` | 🔒 requires auth | authMiddleware | no | `server/app.js:13` |
| GET | `/api/admin/users` | 🔒 requires auth | authMiddleware | no | `server/app.js:14` |

## 3. Frontend: which pages can a visitor open

A frontend guard only improves user experience: users can bypass any browser code. **The API must enforce the same rules** (section 2).

| Page | Guard | Evidence | Role check | Location |
|---|---|---|---|---|
| `/admin/users` | ⚠️ UNGUARDED (looks private) | - | no | `client/src/App.jsx` |
| `/billing` | ⚠️ UNGUARDED (looks private) | - | no | `client/src/App.jsx` |
| `/login` | 🌐 public | - | no | `client/src/App.jsx` |
| `/admin` | 🔒 guarded | guard component around element | no | `client/src/App.jsx` |
| `/dashboard` | 🔒 guarded | guard component around element | no | `client/src/App.jsx` |

## 4. Findings

### 🔴 Critical (2)

#### SEC-001: Admin/internal endpoint has no authentication

- **Where:** `py_api/main.py:15`
- **Evidence:** `GET /admin/export`
- **Why it matters:** Anyone on the internet can call an administrative function.
- **Fix:** Require authentication AND an admin role/permission check on this route (deny by default).
- **Reference:** CWE-306 · OWASP A01 · confidence: medium

#### SEC-002: Admin/internal endpoint has no authentication

- **Where:** `server/app.js:15`
- **Evidence:** `DELETE /api/admin/users/:id`
- **Why it matters:** Anyone on the internet can call an administrative function.
- **Fix:** Require authentication AND an admin role/permission check on this route (deny by default).
- **Reference:** CWE-306 · OWASP A01 · confidence: medium

### 🟠 High (10)

#### SEC-003: Admin endpoint checks login but no role/permission

- **Where:** `py_api/main.py:12`
- **Evidence:** `GET /admin/stats`
- **Why it matters:** Any logged-in (non-admin) user may be able to call this administrative route (privilege escalation).
- **Fix:** Add a role/permission check (e.g. require_admin, @PreAuthorize('hasRole(ADMIN)'), [Authorize(Roles=...)]) and a 403 test with a normal user.
- **Reference:** CWE-285 · OWASP A01 · confidence: medium

#### SEC-004: Admin endpoint checks login but no role/permission

- **Where:** `server/app.js:14`
- **Evidence:** `GET /api/admin/users`
- **Why it matters:** Any logged-in (non-admin) user may be able to call this administrative route (privilege escalation).
- **Fix:** Add a role/permission check (e.g. require_admin, @PreAuthorize('hasRole(ADMIN)'), [Authorize(Roles=...)]) and a 403 test with a normal user.
- **Reference:** CWE-285 · OWASP A01 · confidence: medium

#### SEC-005: Endpoint reachable without authentication

- **Where:** `server/app.js:16`
- **Evidence:** `POST /api/orders`
- **Why it matters:** No login/token/guard evidence was found for this route, so unauthenticated users may call it.
- **Fix:** Add an authentication dependency/guard (or global default-deny) and confirm with a test that expects 401.
- **Reference:** CWE-306 · OWASP A01 · confidence: medium

#### SEC-006: No evidence of strong password hashing

- **Where:** `(repository)`
- **Evidence:** `no bcrypt/argon2/scrypt/PBKDF2 usage detected`
- **Why it matters:** Passwords must be stored with a slow, salted hash; anything else is trivially cracked after a leak.
- **Fix:** Use argon2id or bcrypt through the framework's password hasher.
- **Reference:** CWE-916 · OWASP A02 · confidence: low

#### SEC-007: JWT signing secret hard-coded

- **Where:** `server/app.js:9`
- **Evidence:** `const token = jwt.sign({ id: 1 }, 'sup…****');`
- **Why it matters:** Anyone who reads the code can mint valid tokens for any user.
- **Fix:** Load the signing key from a secret store/environment, rotate it, and invalidate existing tokens.
- **Reference:** CWE-798 · OWASP A07 · confidence: medium

#### SEC-008: Admin page guarded by login only (no role check)

- **Where:** `client/src/App.jsx:7`
- **Evidence:** `page /admin`
- **Why it matters:** Any signed-in user can open the admin UI; they may only be stopped (or not) by the API.
- **Fix:** Add a role/permission guard for admin pages and verify the matching API routes enforce the same role.
- **Reference:** CWE-285 · OWASP A01 · confidence: medium

#### SEC-009: Private-looking page has no route guard

- **Where:** `client/src/App.jsx:8`
- **Evidence:** `page /admin/users`
- **Why it matters:** A visitor who is not signed in can open this page in the browser (the API may still reject the data calls).
- **Fix:** Protect the route (middleware/layout/route guard that redirects to login) and keep enforcing access in the API.
- **Reference:** CWE-284 · OWASP A01 · confidence: medium

#### SEC-010: SQL built with template string interpolation

- **Where:** `server/app.js:17`
- **Evidence:** `db.query('SELECT * FROM orders WHERE owner = ${req.body.owner}');`
- **Why it matters:** Interpolated values are not escaped, so input can inject SQL.
- **Fix:** Use placeholders (`$1`, `?`) with a values array.
- **Reference:** CWE-89 · OWASP A03 · confidence: medium

#### SEC-011: Dynamic code evaluation

- **Where:** `server/app.js:20`
- **Evidence:** `app.get('/api/report', (req, res) => { eval(req.query.expr); res.send('x'); });`
- **Why it matters:** Evaluating strings as code allows code injection if input can reach it.
- **Fix:** Remove eval/exec; parse data with a safe parser (JSON, ast.literal_eval).
- **Reference:** CWE-95 · OWASP A03 · confidence: medium

#### SEC-012: Environment file committed to the repository

- **Where:** `.env:1`
- **Evidence:** `2 KEY=value lines (values hidden)`
- **Why it matters:** Committed .env files normally contain real credentials that stay in git history.
- **Fix:** Remove it from git, add it to .gitignore, rotate every secret it contained, keep a values-free .env.example.
- **Reference:** CWE-540 · OWASP A05 · confidence: high

### 🟡 Medium (12)

#### SEC-013: Possible open redirect via 'next' parameter

- **Where:** `client/src/redirect.js:2`
- **Evidence:** `function afterLogin() { window.location = params.get("next"); }`
- **Why it matters:** An attacker can craft a login link that sends the user to a malicious site after sign-in.
- **Fix:** Accept only relative paths that start with a single `/` (reject `//` and absolute URLs) or compare against an allow-list.
- **Reference:** CWE-601 · OWASP A01 · confidence: low

#### SEC-014: Object-level authorization not evident (possible IDOR)

- **Where:** `py_api/main.py:21`
- **Evidence:** `GET /documents/{doc_id}`
- **Why it matters:** The route takes an object id but the handler shows no check that the object belongs to the caller; users may read or change other users' data.
- **Fix:** Scope every lookup by the caller (owner/tenant) and add a cross-user test that expects 404/403.
- **Reference:** CWE-639 · OWASP A01 · confidence: low

#### SEC-015: Webhook endpoint without visible signature verification

- **Where:** `py_api/main.py:24`
- **Evidence:** `POST /webhooks/payments`
- **Why it matters:** Anyone can post forged events to this URL.
- **Fix:** Verify the provider's signature header (HMAC/Svix/Stripe) before processing.
- **Reference:** CWE-345 · OWASP A08 · confidence: low

#### SEC-016: Object-level authorization not evident (possible IDOR)

- **Where:** `server/app.js:13`
- **Evidence:** `GET /api/users/:id`
- **Why it matters:** The route takes an object id but the handler shows no check that the object belongs to the caller; users may read or change other users' data.
- **Fix:** Scope every lookup by the caller (owner/tenant) and add a cross-user test that expects 404/403.
- **Reference:** CWE-639 · OWASP A01 · confidence: low

#### SEC-017: Endpoint reachable without authentication

- **Where:** `server/app.js:20`
- **Evidence:** `GET /api/report`
- **Why it matters:** No login/token/guard evidence was found for this route, so unauthenticated users may call it.
- **Fix:** Add an authentication dependency/guard (or global default-deny) and confirm with a test that expects 401.
- **Reference:** CWE-306 · OWASP A01 · confidence: medium

#### SEC-018: No rate limiting / lockout found for login endpoints

- **Where:** `(repository)`
- **Evidence:** `no rate-limit library or 429 handling detected`
- **Why it matters:** Without throttling, passwords can be brute-forced and credential-stuffing is cheap.
- **Fix:** Throttle login, registration, password-reset and verification endpoints per IP and per account; add temporary lockout.
- **Reference:** CWE-307 · OWASP A07 · confidence: medium

#### SEC-019: CORS allows any origin

- **Where:** `server/app.js:5`
- **Evidence:** `app.use(cors({ origin: '*' }));`
- **Why it matters:** Any website can call the API from a visitor's browser (dangerous if credentials are allowed).
- **Fix:** List the exact trusted origins; never combine `*` with credentials.
- **Reference:** CWE-942 · OWASP A05 · confidence: medium

#### SEC-020: Cookie set without HttpOnly/Secure/SameSite

- **Where:** `server/app.js:10`
- **Evidence:** `.cookie('session', token)`
- **Why it matters:** Cookies without HttpOnly are readable by scripts; without Secure they travel over HTTP; without SameSite they are sent cross-site.
- **Fix:** Set httponly=True, secure=True (in production) and samesite='lax' or 'strict' for session cookies.
- **Reference:** CWE-1004 · OWASP A05 · confidence: low

#### SEC-021: Auth token stored in localStorage

- **Where:** `client/src/redirect.js:3`
- **Evidence:** `localStorage.setItem("token", "abc");`
- **Why it matters:** Any XSS can read and steal the token.
- **Fix:** Prefer HttpOnly, Secure, SameSite cookies for session tokens.
- **Reference:** CWE-922 · OWASP A02 · confidence: high

#### SEC-022: Private-looking page has no route guard

- **Where:** `client/src/App.jsx:9`
- **Evidence:** `page /billing`
- **Why it matters:** A visitor who is not signed in can open this page in the browser (the API may still reject the data calls).
- **Fix:** Protect the route (middleware/layout/route guard that redirects to login) and keep enforcing access in the API.
- **Reference:** CWE-284 · OWASP A01 · confidence: medium

#### SEC-023: No security headers configured

- **Where:** `(repository)`
- **Evidence:** `no CSP / HSTS / X-Frame-Options / X-Content-Type-Options settings found`
- **Why it matters:** Security headers reduce clickjacking, MIME sniffing and XSS impact.
- **Fix:** Add helmet / SecurityMiddleware / response headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.
- **Reference:** CWE-693 · OWASP A05 · confidence: medium

#### SEC-024: Raw HTML rendering

- **Where:** `client/src/redirect.js:4`
- **Evidence:** `el.innerHTML = userInput;`
- **Why it matters:** Unsanitised content rendered as HTML enables cross-site scripting.
- **Fix:** Render text, or sanitise with a vetted library (DOMPurify) and review the data source.
- **Reference:** CWE-79 · OWASP A03 · confidence: medium

### 🟢 Low (1)

#### SEC-025: Container runs as root

- **Where:** `Dockerfile:1`
- **Evidence:** `no non-root USER instruction`
- **Why it matters:** A compromised process has root inside the container.
- **Fix:** Add a non-root `USER` after installing dependencies.
- **Reference:** CWE-250 · OWASP A05 · confidence: medium

### 🔵 Info (1)

#### SEC-026: Base image uses :latest

- **Where:** `Dockerfile:1`
- **Evidence:** `FROM node:latest`
- **Why it matters:** Unpinned images make builds non-reproducible and can pull vulnerable versions.
- **Fix:** Pin a version or digest.
- **Reference:** CWE-1104 · OWASP A06 · confidence: high

## 5. How to verify (do this before and after fixing)

Replace `$HOST` with your running API. Expected results are what a secure system returns.

```
# no auth found: should be 401/403 unless this route is meant to be public
curl -i -X GET "$HOST/admin/export"
# no auth found: should be 401/403 unless this route is meant to be public
curl -i -X POST "$HOST/webhooks/payments"
# no auth found: should be 401/403 unless this route is meant to be public
curl -i -X DELETE "$HOST/api/admin/users/:id"
# should be 401 without a token/cookie
curl -i -X GET "$HOST/me"
# should be 401 without a token/cookie
curl -i -X GET "$HOST/admin/stats"
# should be 401 without a token/cookie
curl -i -X GET "$HOST/admin/ok"
# logged in as a NORMAL user: must be 403
curl -i -X GET "$HOST/admin/stats" -H "Authorization: Bearer $NORMAL_USER_TOKEN"
# logged in as a NORMAL user: must be 403
curl -i -X GET "$HOST/admin/export" -H "Authorization: Bearer $NORMAL_USER_TOKEN"
# user A requesting user B's object: must be 404/403
curl -i -X GET "$HOST/documents/ID_doc_id" -H "Authorization: Bearer $USER_A_TOKEN"   # id belongs to user B
# user A requesting user B's object: must be 404/403
curl -i -X GET "$HOST/api/users/:id" -H "Authorization: Bearer $USER_A_TOKEN"   # id belongs to user B
```

Add each check as an automated API test so regressions are caught in CI.

## 6. Coverage and limitations

- This is a **static review** of source code: it reads patterns and framework conventions. It does not run the app, probe a live server or test infrastructure, so it **cannot prove that nothing is compromised**.
- Authentication evidence is detected from dependencies, decorators, guards, middleware and global rules. Custom or unusual mechanisms can be missed (false positive) and a guard that exists but is wrong cannot be judged (false negative).
- Business-logic flaws, object-level authorization and role design need human review; findings marked low confidence are leads, not verdicts.
- Not covered: dependency vulnerabilities (use the dependabot-impact-analyzer report), cloud/IAM configuration, runtime hardening, penetration testing.
- 0 test/fixture/example files were skipped. Frameworks recognised: Express/Fastify/Koa, FastAPI, React Router.
- Checked categories: authentication and authorization on every route, frontend route guards, hard-coded secrets and committed env files, injection (SQL, command, code, deserialization), XSS sinks, weak crypto and JWT misuse, CORS/TLS/debug/CSRF/cookie settings, rate limiting, password hashing, security headers, container hardening, open redirects.

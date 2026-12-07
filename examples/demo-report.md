# Dependabot Vulnerability Impact Report — demo

_Generated 2026-12-07 19:41 UTC · advisory source: **demo fixture (stub data)** (unauthenticated)_

## 1. Executive summary

**3 vulnerable package(s)** carrying **3 advisory(ies)** across **2 component(s)**.

| Project risk | Count |   | Breaking change on fix | Count |
|---|---:|---|---|---:|
| 🔴 Critical | 1 |   | 🔴 Likely | 0 |
| 🟠 High | 1 |   | 🟠 Possible | 2 |
| 🟡 Medium | 1 |   | 🟢 Unlikely | 1 |
| 🟢 Low | 0 |   | ⚪ Unknown (no fix yet) | 0 |

### Findings at a glance

| # | Risk | Package | Component | Installed → Fix | Scope | Breaking? | Blast radius | Fix type |
|---|---|---|---|---|---|---|---|---|
| 1 | 🔴 Critical | `qs` | `web` | 6.7.0 → 6.7.3 | transitive, runtime | 🟠 Possible | app-wide | parent-upgrade |
| 2 | 🟠 High | `lodash` | `web` | 4.17.20 → 4.17.21 | direct, runtime | 🟢 Unlikely | app-wide | lockfile-refresh |
| 3 | 🟡 Medium | `flask` | `api` | 2.0.0 → 2.2.5 | direct, runtime | 🟠 Possible | app-wide | lockfile-refresh |

### Suggested merge / test order

Low-breaking-risk fixes first (quick wins), riskiest last so they get the most testing time.

1. `lodash` 4.17.20 → 4.17.21 — high risk, breaking: unlikely
2. `qs` 6.7.0 → 6.7.3 — critical risk, breaking: possible
3. `flask` 2.0.0 → 2.2.5 — medium risk, breaking: possible

## 2. Regression testing scope: which features and modules to retest

Retest these **product features** (highest risk first). Each one is listed because its code **imports a vulnerable package** (directly or through the dependency that pulls it in). Feature names are inferred from file paths; adjust `assets/feature-areas.json` to match your product. **No automated test found** means test it manually.

### `api`

**1 feature area(s) to retest, 0 with no automated test.**

| Priority | Feature to test | What to test | Triggered by | Code affected | Automated tests |
|---|---|---|---|---|---|
| 🟡 Medium | **API layer / Endpoints / Request handling** | ☐ Hit every endpoint with valid and invalid payloads<br>☐ Check status codes, error envelope and OpenAPI/schema output<br>☐ Authentication and rate-limit middleware still apply<br>☐ CORS and headers<br>☐ Run tests; hit all routes<br>☐ Run the FULL test-suite plus a smoke test of the production build. | `flask` · medium | `app`<br>(1 files) | `api/tests/test_main.py` |

**Automated checks to run for this component:**

- [ ] `pytest`  _(in `api`, test)_

### `web`

**2 feature area(s) to retest, 1 with no automated test.**

| Priority | Feature to test | What to test | Triggered by | Code affected | Automated tests |
|---|---|---|---|---|---|
| 🔴 Critical | **API layer / Endpoints / Request handling** | ☐ Hit every endpoint with valid and invalid payloads<br>☐ Check status codes, error envelope and OpenAPI/schema output<br>☐ Authentication and rate-limit middleware still apply<br>☐ CORS and headers<br>☐ Hit every route; verify middleware order, CORS and error handlers<br>☐ Run the FULL test-suite plus a smoke test of the production build. | `lodash` · high<br>`qs` · critical | `src (top-level files)`<br>(1 files) | ⚠️ **No automated test found** |
| 🔴 Critical | **User management: Users / Profile / Accounts** | ☐ Create, view, edit and delete a user/profile record<br>☐ Check role and permission rules (who can see or edit what)<br>☐ Check cross-account data isolation (user A must not see user B's data)<br>☐ Account settings and profile update<br>☐ Validation messages for invalid input<br>☐ Hit every route; verify middleware order, CORS and error handlers<br>☐ Run the FULL test-suite plus a smoke test of the production build. | `lodash` · high<br>`qs` · critical | `routes`<br>(1 files) | `web/test/users.test.js` |

**Automated checks to run for this component:**

- [ ] `npm run lint`  _(in `web`, lint)_
- [ ] `npm test`  _(in `web`, test)_

## 3. Vulnerability details

### 3.1 🔴 CRITICAL — `qs` 6.7.0 → 6.7.3

| | |
|---|---|
| Component | `web` (npm) |
| Dependency type | transitive, runtime |
| Dependency path | `express` → `qs` |
| Advisory severity | 🔴 Critical |
| **Project risk** | **🔴 Critical** |
| **Breaking change?** | **🟠 Possible** (upgrade type: patch) |

**Advisories**

- GHSA-demo-qs — *Prototype pollution in qs* (critical · CVSS 9.8)
  - affected: `< 6.7.3` · fixed in: `6.7.3`

**Why this risk rating**

- Highest advisory severity: CRITICAL.
- Runtime package with app-wide reach.

**Fix** (parent-upgrade)

```bash
npm install <direct-parent>@latest   # preferred: let the parent release adopt the fix
# fallback: add to package.json  "overrides": { "qs": "6.7.3" }  (then npm install)
```
- Parents pin the vulnerable range: express@4.17.1 requires qs@'6.7.0'

**Breaking-change assessment — Possible**

- Patch bump 6.7.0 -> 6.7.3: bug/security fix only by convention.
- Requires upgrading a parent package or forcing an override, which widens the blast radius.

**Affected modules / code**

_Transitive: reached through `express`._

Blast radius: **app-wide** (2 of 2 source files)

| Module | Files | Example usage |
|---|---:|---|
| `routes` | 1 | `web/src/routes/users.js:1` |
| `src (top-level files)` | 1 | `web/src/server.js:1` |

**What to test before production**

Areas: HTTP server / middleware

- [ ] `npm run lint` (in `web`) — lint
- [ ] `npm test` (in `web`) — test
- [ ] `web/test/users.test.js` — imports an affected file
- [ ] Hit every route; verify middleware order, CORS and error handlers
- [ ] Run the FULL test-suite plus a smoke test of the production build.

---

### 3.2 🟠 HIGH — `lodash` 4.17.20 → 4.17.21

| | |
|---|---|
| Component | `web` (npm) |
| Dependency type | direct, runtime |
| Dependency path | `lodash` |
| Advisory severity | 🟠 High |
| **Project risk** | **🟠 High** |
| **Breaking change?** | **🟢 Unlikely** (upgrade type: patch) |

**Advisories**

- [GHSA-demo-lodash](https://github.com/advisories/GHSA-demo-lodash) / CVE-0000-0001 — *Command injection in lodash template* (high · CVSS 7.2)
  - affected: `< 4.17.21` · fixed in: `4.17.21` · CWE: CWE-77

**Why this risk rating**

- Highest advisory severity: HIGH.
- Runtime package with app-wide reach.

**Fix** (lockfile-refresh)

```bash
npm update lodash   # lockfile only; range '^4.17.20' already allows 4.17.21
```

**Breaking-change assessment — Unlikely**

- Patch bump 4.17.20 -> 4.17.21: bug/security fix only by convention.
- Package is used app-wide (2 source files): more code paths to regress.

**Affected modules / code**

Blast radius: **app-wide** (2 of 2 source files)

| Module | Files | Example usage |
|---|---:|---|
| `routes` | 1 | `web/src/routes/users.js:2` |
| `src (top-level files)` | 1 | `web/src/server.js:2` |

**What to test before production**

Areas: utility helpers

- [ ] `npm run lint` (in `web`) — lint
- [ ] `npm test` (in `web`) — test
- [ ] `web/test/users.test.js` — imports an affected file
- [ ] Run unit tests around data transformation code
- [ ] Run the FULL test-suite plus a smoke test of the production build.

---

### 3.3 🟡 MEDIUM — `flask` 2.0.0 → 2.2.5

| | |
|---|---|
| Component | `api` (pypi) |
| Dependency type | direct, runtime |
| Dependency path | `flask` |
| Advisory severity | 🟡 Medium |
| **Project risk** | **🟡 Medium** |
| **Breaking change?** | **🟠 Possible** (upgrade type: minor) |

**Advisories**

- GHSA-demo-flask — *Session cookie disclosure* (medium · CVSS 5.3)
  - affected: `< 2.2.5` · fixed in: `2.2.5`

**Why this risk rating**

- Highest advisory severity: MEDIUM.
- Runtime package with app-wide reach.

**Fix** (lockfile-refresh)

```bash
pip install --upgrade 'flask>=2.2.5'
```

**Breaking-change assessment — Possible**

- Minor bump 2.0.0 -> 2.2.5: new features, normally backwards compatible.
- Package is used app-wide (1 source files): more code paths to regress.

**Affected modules / code**

Blast radius: **app-wide** (1 of 2 source files)

| Module | Files | Example usage |
|---|---:|---|
| `app` | 1 | `api/app/main.py:1` |

**What to test before production**

Areas: HTTP routing

- [ ] `pytest` (in `api`) — test
- [ ] `api/tests/test_main.py` — imports an affected file
- [ ] Run tests; hit all routes
- [ ] Run the FULL test-suite plus a smoke test of the production build.

---

## 4. Coverage and limits

- Components scanned: `api` (pypi), `web` (npm)
- `api`: requirements*.txt used as lock: only '==' pinned lines are analysed.
- Usage tracing is static (imports/config text). Dynamic imports, reflection and runtime plugin loading can hide usage; module and test mapping is heuristic.
- Breaking-change levels combine semver distance with registry metadata; **read the changelog** for major bumps before merging.

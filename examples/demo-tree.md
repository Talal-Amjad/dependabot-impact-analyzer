# Dependabot Impact Tree — demo

Legend: 🔴 critical · 🟠 high · 🟡 medium · 🟢 low risk   |   ⚡ breaking change: likely / possible / unlikely

## A. By component → vulnerability

```
demo  (2 components with findings · 3 vulnerable packages)
├── api [pypi]
│   └── 🟡 MEDIUM flask  2.0.0 → 2.2.5   ⚡possible
│       ├── Advisories
│       │   └── GHSA-demo-flask medium — Session cookie disclosure
│       ├── Why
│       │   └── direct, runtime · flask
│       ├── Fix
│       │   └── pip install --upgrade 'flask>=2.2.5'
│       ├── Affected modules [app-wide]
│       │   └── app  (1 file)
│       ├── Test
│       │   ├── api/tests/test_main.py
│       │   └── run: pytest
│       └── Breaking-change signals
│           ├── Minor bump 2.0.0 -> 2.2.5: new features, normally backwards compatible.
│           └── Package is used app-wide (1 source files): more code paths to regress.
└── web [npm]
    ├── 🔴 CRITICAL qs  6.7.0 → 6.7.3   ⚡possible
    │   ├── Advisories
    │   │   └── GHSA-demo-qs critical — Prototype pollution in qs
    │   ├── Why
    │   │   └── transitive, runtime · express → qs
    │   ├── Fix
    │   │   ├── npm install <direct-parent>@latest
    │   │   └── # fallback: add to package.json  "overrides": { "qs": "6.7.3" }  (then npm install)
    │   ├── Affected modules [app-wide]
    │   │   ├── routes  (1 file)
    │   │   └── src (top-level files)  (1 file)
    │   ├── Test
    │   │   ├── web/test/users.test.js
    │   │   ├── run: npm run lint
    │   │   └── run: npm test
    │   └── Breaking-change signals
    │       ├── Patch bump 6.7.0 -> 6.7.3: bug/security fix only by convention.
    │       └── Requires upgrading a parent package or forcing an override, which widens the blast radius.
    └── 🟠 HIGH lodash  4.17.20 → 4.17.21   ⚡unlikely
        ├── Advisories
        │   └── GHSA-demo-lodash high — Command injection in lodash template
        ├── Why
        │   └── direct, runtime · lodash
        ├── Fix
        │   └── npm update lodash
        ├── Affected modules [app-wide]
        │   ├── routes  (1 file)
        │   └── src (top-level files)  (1 file)
        ├── Test
        │   ├── web/test/users.test.js
        │   ├── run: npm run lint
        │   └── run: npm test
        └── Breaking-change signals
            ├── Patch bump 4.17.20 -> 4.17.21: bug/security fix only by convention.
            └── Package is used app-wide (2 source files): more code paths to regress.
```

## B. Regression test map: feature -> vulnerable packages -> tests (what to retest)

```
demo
├── api
│   └── 🟡 API layer / Endpoints / Request handling  (1 file)
│       ├── 🟡 flask 2.0.0 → 2.2.5  ⚡possible
│       ├── code: app
│       ├── ☐ Hit every endpoint with valid and invalid payloads
│       ├── ☐ Check status codes, error envelope and OpenAPI/schema output
│       ├── ☐ Authentication and rate-limit middleware still apply
│       ├── ☐ CORS and headers
│       └── tests: api/tests/test_main.py
└── web
    ├── 🔴 API layer / Endpoints / Request handling  (1 file)
    │   ├── 🔴 qs 6.7.0 → 6.7.3  ⚡possible
    │   ├── 🟠 lodash 4.17.20 → 4.17.21  ⚡unlikely
    │   ├── code: src (top-level files)
    │   ├── ☐ Hit every endpoint with valid and invalid payloads
    │   ├── ☐ Check status codes, error envelope and OpenAPI/schema output
    │   ├── ☐ Authentication and rate-limit middleware still apply
    │   ├── ☐ CORS and headers
    │   └── tests: ⚠ NONE FOUND - test this feature manually
    └── 🔴 User management: Users / Profile / Accounts  (1 file)
        ├── 🔴 qs 6.7.0 → 6.7.3  ⚡possible
        ├── 🟠 lodash 4.17.20 → 4.17.21  ⚡unlikely
        ├── code: routes
        ├── ☐ Create, view, edit and delete a user/profile record
        ├── ☐ Check role and permission rules (who can see or edit what)
        ├── ☐ Check cross-account data isolation (user A must not see user B's data)
        ├── ☐ Account settings and profile update
        └── tests: web/test/users.test.js
```

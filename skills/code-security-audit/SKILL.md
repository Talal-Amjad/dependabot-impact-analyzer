---
name: code-security-audit
description: Audits a code repository for security weaknesses and writes one report (Markdown and PDF). Checks that every backend API endpoint requires authentication and the right role, that frontend pages and routes are guarded, and scans for hard-coded secrets, injection, XSS, weak crypto or JWT use, CORS, cookie, CSRF, TLS and debug misconfiguration, missing rate limiting, password hashing and security headers. Works for Python, JavaScript/TypeScript, Java, C#, PHP, Ruby and Go. Use when the user asks for a security audit, code security review, vulnerability or breach check of the code, whether endpoints or pages are protected, whether a normal user can reach admin APIs or pages, or an authorization / access control review.
license: MIT
compatibility: Needs Python 3.10+ (standard library only) and git. Works offline; no GitHub token or login is used.
metadata:
  author: Talal-Amjad
  version: "1.0.1"
---

# Code Security Audit

Answers: **is every API endpoint and UI page protected, and is anything in the code a security risk?**
A static review: scripts read the source and report evidence with file and line. Claude's job is to run the
scan, sanity-check the top findings against the code, and explain them plainly.

## Invocation

Triggered by a request for a security / code audit, or by the plugin command `/security-audit [path]`.

### Ask ONE question first, and WAIT for the answer before any other step: "What should I analyze?" (use the question tool; exactly these 2 options)

1. **Default branch (Recommended)**: the committed default branch (`main`/`master`) of the local clone. Run with `--from local`.
2. **Current branch**: the branch checked out right now (committed state). Run with `--from current`.

Never skip this question and never choose for the user (the only exception is a run with no human present, where you use option 1 and say so). Do not add other questions or options. Both read only the local git repository (uncommitted edits excluded) so
the same commit always gives the same report. Use `--from working-tree` only if the folder is not a git repo.

### Credential and safety rules (non-negotiable)

- **No GitHub token or login is ever used or requested.** Never extract or reuse a token from a git remote,
  `.git/config`, `.env` files, config or the environment. The scripts print a warning if a remote URL embeds a token;
  pass that on and recommend revoking it.
- **Never print secret values** you find. Quote only the masked excerpt the report already contains.
- The audit is read-only static analysis: do not start the app, send requests to live systems or "test" exploits.

## Deliverable (one report, Markdown and PDF)

`security-audit-report.md` and `security-audit-report.pdf`, nothing else in the output folder (intermediate JSON stays in a
temporary folder whose path the script prints). If the PDF is missing, run
`python scripts/render_pdf.py <output-dir>/security-audit-report.md`.

## Workflow

```
- [ ] 1. Ask the one question, then run the audit
- [ ] 2. Sanity-check the top findings in the code
- [ ] 3. Re-render if you adjusted anything, deliver the report with a short summary
```

### 1. Run
```bash
python scripts/run_audit.py <repo-path> --from local|current --out <output-dir>
```
Write the output **outside** the audited repo (or into a git-ignored folder).

### 2. Sanity-check
Open the report and verify at least every Critical and High item in the code (`file:line`):
- **Endpoint without auth:** read the handler and its router; look for auth done another way (API gateway, custom middleware,
  mTLS, signed device tokens). If it is intentionally public, say so and ask that it be documented and rate-limited.
- **Admin without role check:** confirm whether a role/permission check exists deeper in the service layer.
- **Possible IDOR:** confirm whether the data lookup is scoped by the caller (owner/tenant).
- **Secrets:** confirm the value is real (not a placeholder) and whether it is in git history.
Drop or downgrade a finding only with a reason you can state; never invent findings.

### 3. Deliver
Reply with a short summary only: which commit was analysed, counts by severity, the top items to fix first, and what
the report could not establish. Do not paste the report into the chat.

## What it checks

| Area | Examples |
|---|---|
| Backend access control | Every route: auth required? role check on admin-like routes? object-level (IDOR) scoping? webhooks verified? |
| Frontend access control | Pages/routes guarded (middleware, layout, route guards)? admin pages role-guarded? |
| Secrets | Cloud/API keys, private keys, tokens, committed `.env`, hard-coded passwords and JWT secrets |
| Injection / XSS | SQL by string building, shell/eval, unsafe deserialization, raw HTML sinks, path traversal |
| Crypto / auth | Disabled JWT verification, weak hashes/ciphers, predictable tokens, no password hashing evidence |
| Config / hardening | CORS `*`, CSRF off, debug on, TLS verify off, cookie flags, rate limiting, security headers, Docker root |

Check details and framework support: [references/checks.md](references/checks.md).

## Principles

- **Evidence over alarm:** every finding has file, line, why it matters, a fix and a confidence level.
- **Be honest about limits:** a static scan cannot prove "nothing is compromised"; say what is not covered.
- **Frontend guards are not security:** always pair a UI finding with the API that must enforce it.
- **Deterministic:** same commit, same report (header shows branch @ commit and a fingerprint).

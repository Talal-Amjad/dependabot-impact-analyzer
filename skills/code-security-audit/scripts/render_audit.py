#!/usr/bin/env python3
"""Render audit.json to security-audit-report.md (+ .pdf).

Usage: render_audit.py audit.json --outdir DIR [--no-pdf]
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "🔵"}
SEV = ["critical", "high", "medium", "low", "info"]


def esc(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def render(d):
    m, s, eps, routes, fs = d["meta"], d["summary"], d["endpoints"], d["routes"], d["findings"]
    L = []
    w = L.append
    w("# Code Security Audit — %s\n" % m["repo"])
    src = m.get("source") or {}
    if src.get("sha"):
        w("**Analyzed:** branch `%s` @ commit `%s`  " % (src.get("branch"), src["sha"][:10]))
    else:
        w("**Analyzed:** working folder (not a pinned commit)  ")
    w("**Result fingerprint:** `%s`\n" % m["fingerprint"])
    w("_Run info (excluded when comparing runs): generated %s · %d files scanned · frameworks detected: %s_\n" % (
        m["generated"], m["files_scanned"], ", ".join(m["frameworks"]) or "none"))
    prot = [e for e in eps if e["auth"] == "protected"]
    unprot = [e for e in eps if e["auth"] == "unprotected"]
    pub = [e for e in unprot if e.get("public_by_design")]
    risky_unprot = [e for e in unprot if not e.get("public_by_design")]
    guarded = [r for r in routes if r["guard"] == "guarded"]
    w("## 1. Executive summary\n")
    w("| Severity | Findings |\n|---|---|")
    for sv in SEV:
        w("| %s %s | %d |" % (ICON[sv], sv.title(), s[sv]))
    w("")
    w("**Backend API:** %d endpoints found: **%d with authentication evidence**, **%d public** (login/health/webhook-style, verify they are meant to be open), **%d unprotected and not obviously public**.  " % (
        len(eps), len(prot), len(pub) + len([e for e in unprot if e["path"] and "webhook" in e["path"].lower() and not e.get("public_by_design")]), len(risky_unprot)))
    w("**Frontend:** %d pages found: **%d guarded** (middleware / layout / route guard), %d without a guard (%d of them look private)." % (
        len(routes), len(guarded), len(routes) - len(guarded), sum(1 for r in routes if r["guard"] == "unguarded" and r["private_like"])))
    w("")
    top = [f for f in fs if f["severity"] in ("critical", "high")]
    if top:
        w("**Fix first:**\n")
        for f in top[:8]:
            w("- %s **%s**: %s (`%s%s`)" % (ICON[f["severity"]], f["id"], f["title"], f["file"], (":%d" % f["line"]) if f["line"] else ""))
        w("")
    else:
        w("**No critical or high findings were detected by the automated checks.** This is not proof the application is secure: see section 6 for what a static scan can and cannot establish.\n")
    w("## 2. Backend API: who can call what\n")
    w("Authentication = a login/token/guard dependency was found on the route, on its router, or globally. "
      "**Role check** = an admin/role/permission requirement was found. These are static findings: confirm with the tests in section 5.\n")
    if eps:
        w("| Method | Path | Access | Evidence | Role check | Location |\n|---|---|---|---|---|---|")
        order = sorted(eps, key=lambda e: (e["auth"] == "protected", e.get("public_by_design", False), e["file"], e["line"]))
        for e in order:
            if e["auth"] == "protected":
                acc = "🔒 requires auth"
            elif e.get("public_by_design"):
                acc = "🌐 public (by name)"
            else:
                acc = "⚠️ NO AUTH FOUND"
            w("| %s | `%s` | %s | %s | %s | `%s:%d` |" % (e["method"], esc(e["path"]), acc, esc(e["evidence"] or "-"),
                                                          "yes" if e["role_check"] else "no", esc(e["file"]), e["line"]))
    else:
        w("_No HTTP endpoints were recognised (unsupported framework or no backend in this repo)._")
    w("")
    w("## 3. Frontend: which pages can a visitor open\n")
    w("A frontend guard only improves user experience: users can bypass any browser code. **The API must enforce the same rules** (section 2).\n")
    if routes:
        w("| Page | Guard | Evidence | Role check | Location |\n|---|---|---|---|---|")
        for r in sorted(routes, key=lambda r: (r["guard"] == "guarded", not r["private_like"], r["path"])):
            tag = "🔒 guarded" if r["guard"] == "guarded" else ("⚠️ UNGUARDED (looks private)" if r["private_like"] else "🌐 public")
            w("| `%s` | %s | %s | %s | `%s` |" % (esc(r["path"]), tag, esc(r["evidence"] or "-"), "yes" if r["role_check"] else "no", esc(r["file"])))
        if m.get("frontend_middleware"):
            w("\nRoute-protection middleware: %s" % ", ".join("`%s`" % x for x in m["frontend_middleware"]))
    else:
        w("_No frontend routes were recognised._")
    w("")
    w("## 4. Findings\n")
    if not fs:
        w("No findings.\n")
    for sv in SEV:
        grp = [f for f in fs if f["severity"] == sv]
        if not grp:
            continue
        w("### %s %s (%d)\n" % (ICON[sv], sv.title(), len(grp)))
        for f in grp:
            loc = "`%s%s`" % (f["file"], (":%d" % f["line"]) if f["line"] else "")
            w("#### %s: %s\n" % (f["id"], f["title"]))
            w("- **Where:** %s" % loc)
            if f["excerpt"]:
                w("- **Evidence:** `%s`" % esc(f["excerpt"]).replace("`", "'"))
            w("- **Why it matters:** %s" % f["why"])
            w("- **Fix:** %s" % f["fix"])
            tags = " · ".join(x for x in (f.get("cwe"), ("OWASP " + f["owasp"]) if f.get("owasp") else "", "confidence: " + f["confidence"]) if x)
            w("- **Reference:** %s\n" % tags)
    w("## 5. How to verify (do this before and after fixing)\n")
    w("Replace `$HOST` with your running API. Expected results are what a secure system returns.\n")
    shown = 0
    w("```")
    for e in [x for x in eps if x["auth"] == "unprotected" and not x.get("public_by_design")][:3] + [x for x in eps if x["auth"] == "protected"][:3]:
        pth = e["path"].replace("{", "1").replace("}", "")
        if e["auth"] == "protected":
            w("# should be 401 without a token/cookie")
            w("curl -i -X %s \"$HOST%s\"" % (e["method"] if e["method"] != "ANY" else "GET", pth))
        else:
            w("# no auth found: should be 401/403 unless this route is meant to be public")
            w("curl -i -X %s \"$HOST%s\"" % (e["method"] if e["method"] != "ANY" else "GET", pth))
        shown += 1
    admin = [x for x in eps if "admin" in x["path"].lower()][:2]
    for e in admin:
        w("# logged in as a NORMAL user: must be 403")
        w("curl -i -X %s \"$HOST%s\" -H \"Authorization: Bearer $NORMAL_USER_TOKEN\"" % (e["method"] if e["method"] != "ANY" else "GET", e["path"].replace("{", "1").replace("}", "")))
    idor = [x for x in eps if x["id_param"] and x["auth"] == "protected"][:2]
    for e in idor:
        w("# user A requesting user B's object: must be 404/403")
        w("curl -i -X %s \"$HOST%s\" -H \"Authorization: Bearer $USER_A_TOKEN\"   # id belongs to user B" % (e["method"] if e["method"] != "ANY" else "GET", e["path"].replace("{", "ID_").replace("}", "")))
    w("```\n")
    w("Add each check as an automated API test so regressions are caught in CI.\n")
    w("## 6. Coverage and limitations\n")
    w("- This is a **static review** of source code: it reads patterns and framework conventions. It does not run the app, probe a live server or test infrastructure, so it **cannot prove that nothing is compromised**.")
    w("- Authentication evidence is detected from dependencies, decorators, guards, middleware and global rules. Custom or unusual mechanisms can be missed (false positive) and a guard that exists but is wrong cannot be judged (false negative).")
    w("- Business-logic flaws, object-level authorization and role design need human review; findings marked low confidence are leads, not verdicts.")
    w("- Not covered: dependency vulnerabilities (use the dependabot-impact-analyzer report), cloud/IAM configuration, runtime hardening, penetration testing.")
    w("- %d test/fixture/example files were skipped. Frameworks recognised: %s." % (m["test_files_skipped"], ", ".join(m["frameworks"]) or "none"))
    w("- Checked categories: authentication and authorization on every route, frontend route guards, hard-coded secrets and committed env files, injection (SQL, command, code, deserialization), XSS sinks, weak crypto and JWT misuse, CORS/TLS/debug/CSRF/cookie settings, rate limiting, password hashing, security headers, container hardening, open redirects.")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("audit")
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--no-pdf", action="store_true")
    a = ap.parse_args()
    d = json.load(open(a.audit, encoding="utf-8"))
    os.makedirs(a.outdir, exist_ok=True)
    md = os.path.join(a.outdir, "security-audit-report.md")
    open(md, "w", encoding="utf-8").write(render(d))
    print("wrote", md)
    if not a.no_pdf:
        from render_pdf import convert
        try:
            convert(md)
        except Exception as exc:  # noqa: BLE001
            print("PDF export skipped:", exc)


if __name__ == "__main__":
    main()

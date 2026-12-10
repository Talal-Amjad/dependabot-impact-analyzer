#!/usr/bin/env python3
"""Static security audit of a source tree: access control (API + UI), standard checks, hardening.

Usage: audit_code.py <repo-dir> --out audit.json [--name NAME] [--source-meta source.json]
Everything is derived from the code; nothing is executed and no network is used.
"""
import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks  # noqa: E402
import endpoints as ep_mod  # noqa: E402
import frontend  # noqa: E402
from util import ADMIN_PATH, PUBLIC_PATH, SENSITIVE_PATH, is_test, iter_files  # noqa: E402

SEV = ["critical", "high", "medium", "low", "info"]
SIG = re.compile(r"(signature|hmac|svix|verify|secret|x-hub|stripe-signature|webhook[_-]?secret|constant_time|compare_digest)", re.I)


def F(sev, cat, title, e, why, fix, conf="medium", cwe="", owasp="", extra=""):
    return {"severity": sev, "category": cat, "title": title, "file": e["file"], "line": e["line"],
            "excerpt": "%s %s%s" % (e.get("method", ""), e.get("path", ""), extra), "why": why, "fix": fix,
            "confidence": conf, "cwe": cwe, "owasp": owasp, "endpoint": True}


def access_findings(eps, routes, rails):
    out = []
    prot = [e for e in eps if e["auth"] == "protected"]
    for e in eps:
        public_name = bool(PUBLIC_PATH.search(e["path"])) or e.get("permit_all") or e.get("public_marked")
        write = e["method"] in ("POST", "PUT", "PATCH", "DELETE", "ANY")
        admin = bool(ADMIN_PATH.search(e["path"]))
        e["public_by_design"] = bool(public_name) and e["auth"] == "unprotected"
        if e["auth"] == "unprotected":
            if admin:
                out.append(F("critical", "Access control", "Admin/internal endpoint has no authentication", e,
                             "Anyone on the internet can call an administrative function.",
                             "Require authentication AND an admin role/permission check on this route (deny by default).",
                             "medium", "CWE-306", "A01"))
            elif re.search(r"webhook", e["path"], re.I):
                if not SIG.search(e.get("excerpt", "")):
                    out.append(F("medium", "Access control", "Webhook endpoint without visible signature verification", e,
                                 "Anyone can post forged events to this URL.",
                                 "Verify the provider's signature header (HMAC/Svix/Stripe) before processing.",
                                 "low", "CWE-345", "A08"))
            elif not public_name:
                sev = "high" if write else ("medium" if SENSITIVE_PATH.search(e["path"]) else "low")
                out.append(F(sev, "Access control", "Endpoint reachable without authentication", e,
                             "No login/token/guard evidence was found for this route, so unauthenticated users may call it.",
                             "Add an authentication dependency/guard (or global default-deny) and confirm with a test that expects 401.",
                             "medium", "CWE-306", "A01"))
        else:
            if admin and not e["role_check"]:
                out.append(F("high", "Access control", "Admin endpoint checks login but no role/permission", e,
                             "Any logged-in (non-admin) user may be able to call this administrative route (privilege escalation).",
                             "Add a role/permission check (e.g. require_admin, @PreAuthorize('hasRole(ADMIN)'), [Authorize(Roles=...)]) and a 403 test with a normal user.",
                             "medium", "CWE-285", "A01"))
            if e["id_param"] and e.get("ownership") is False:
                out.append(F("medium", "Access control", "Object-level authorization not evident (possible IDOR)", e,
                             "The route takes an object id but the handler shows no check that the object belongs to the caller; users may read or change other users' data.",
                             "Scope every lookup by the caller (owner/tenant) and add a cross-user test that expects 404/403.",
                             "low", "CWE-639", "A01"))
    if eps and not prot:
        out.append({"severity": "high", "category": "Access control", "title": "No authentication detected on any endpoint",
                    "file": "(repository)", "line": 0, "excerpt": "%d endpoints found, 0 with auth evidence" % len(eps),
                    "why": "Either the API is open, or auth is implemented in a way this scanner does not recognise.",
                    "fix": "Confirm how requests are authenticated; if it is a custom mechanism, review every route manually.",
                    "confidence": "low", "cwe": "CWE-306", "owasp": "A01"})
    for r in routes:
        if r["guard"] == "unguarded" and r["private_like"]:
            out.append({"severity": "high" if r["admin_like"] else "medium", "category": "Frontend access",
                        "title": "Private-looking page has no route guard", "file": r["file"], "line": r["line"],
                        "excerpt": "page %s" % r["path"],
                        "why": "A visitor who is not signed in can open this page in the browser (the API may still reject the data calls).",
                        "fix": "Protect the route (middleware/layout/route guard that redirects to login) and keep enforcing access in the API.",
                        "confidence": "medium", "cwe": "CWE-284", "owasp": "A01", "frontend": True})
        elif r["guard"] == "guarded" and r["admin_like"] and not r["role_check"]:
            out.append({"severity": "high", "category": "Frontend access", "title": "Admin page guarded by login only (no role check)",
                        "file": r["file"], "line": r["line"], "excerpt": "page %s" % r["path"],
                        "why": "Any signed-in user can open the admin UI; they may only be stopped (or not) by the API.",
                        "fix": "Add a role/permission guard for admin pages and verify the matching API routes enforce the same role.",
                        "confidence": "medium", "cwe": "CWE-285", "owasp": "A01", "frontend": True})
    for sk in rails.get("skips", []):
        out.append({"severity": "medium", "category": "Access control", "title": "Rails controller skips authentication filter",
                    "file": sk["file"], "line": 1, "excerpt": "skip_before_action :%s %s" % (sk["name"], sk["rest"]),
                    "why": "Actions covered by the skip are reachable without authentication.",
                    "fix": "Limit the skip to genuinely public actions with `only:` and test them.", "confidence": "medium",
                    "cwe": "CWE-306", "owasp": "A01"})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo")
    ap.add_argument("--out", default="audit.json")
    ap.add_argument("--name")
    ap.add_argument("--source-meta")
    a = ap.parse_args()
    files = list(iter_files(a.repo))
    eps, rails = ep_mod.discover(files)
    routes, mw = frontend.discover(files)
    findings = access_findings(eps, routes, rails) + checks.run(files, eps)
    order = {s: i for i, s in enumerate(SEV)}
    findings.sort(key=lambda f: (order[f["severity"]], f["category"], f["file"], f["line"], f["title"]))
    for i, f in enumerate(findings, 1):
        f["id"] = "SEC-%03d" % i
    langs = {}
    for f, _ in files:
        ext = os.path.splitext(f)[1].lower()
        if ext:
            langs[ext] = langs.get(ext, 0) + 1
    meta = {"repo": a.name or os.path.basename(os.path.abspath(a.repo)), "generated": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
            "files_scanned": len(files), "source": None, "frameworks": sorted({e["framework"] for e in eps} | {r["framework"] for r in routes}),
            "frontend_middleware": mw, "test_files_skipped": sum(1 for f, _ in files if is_test(f))}
    if a.source_meta:
        meta["source"] = json.load(open(a.source_meta, encoding="utf-8"))
    summary = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV}
    import hashlib
    meta["fingerprint"] = hashlib.sha256(json.dumps(
        [[f["severity"], f["title"], f["file"], f["line"]] for f in findings] + [[e["method"], e["path"], e["auth"]] for e in eps],
        sort_keys=True).encode()).hexdigest()[:12]
    json.dump({"meta": meta, "summary": summary, "endpoints": eps, "routes": routes, "findings": findings},
              open(a.out, "w", encoding="utf-8"), indent=1)
    print("audit: %d endpoints, %d UI routes, %d findings %s -> %s" % (len(eps), len(routes), len(findings), summary, a.out))


if __name__ == "__main__":
    main()

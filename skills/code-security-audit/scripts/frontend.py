"""Frontend route inventory + guard evidence (Next.js app/pages router, React Router, Vue Router, Angular).

Route: {path, file, framework, kind: page|layout, guard: guarded|unguarded, evidence, private_like, admin_like,
        role_check}
A frontend guard is a UX convenience, never a security boundary: the report always pairs it with the API check.
"""
import re

from util import ADMIN_PATH, SENSITIVE_PATH, balanced, is_test, line_of

PRIVATE_PATH = re.compile(r"(^|/)(dashboard|account|settings|profile|billing|admin|manage|management|internal|"
                          r"portal|my|app|orders?|checkout|payments?|users?|members?|reports?|console|panel|"
                          r"workspace|team|children|devices|rules|activity|notifications|audit)(/|$)", re.I)
PUBLIC_PAGE = re.compile(r"(^|/)(login|log-in|signin|sign-in|register|signup|sign-up|forgot|reset|verify|check-email|"
                         r"welcome|about|pricing|contact|terms|privacy|blog|docs|faq|help|home|landing|legal|"
                         r"cookies|security|not-found|404|error|unauthorized|403)(/|$|-)", re.I)
GUARD_RE = re.compile(r"((replace|push|redirect|navigate)\([^)]*(login|signin|sign-in|unauthorized)|useAuth|useSession|useUser|getServerSession|auth\(\)|currentUser|"
                      r"RequireAuth|ProtectedRoute|PrivateRoute|AuthGuard|withAuth|requireAuth|isAuthenticated|"
                      r"cookies\(\)|clerk|supabase\.auth|"
                      r"AuthProvider|SessionProvider|checkAuth|loginRequired|isLoggedIn|authGuard|canActivate|"
                      r"requiresAuth|requireLogin)", re.I)
ROLE_RE = re.compile(r"(isAdmin|is_admin|hasRole|role\s*[=!]==?|roles?\.includes|ability\b|"
                     r"requiresAdmin|requiredRole|RoleGuard|AdminGuard|superuser|isStaff|RequireAdmin)", re.I)


def _route_from_dir(d):
    d = re.sub(r"\([^/]*\)/?", "", d)                       # route groups
    d = re.sub(r"\[\.\.\.(\w+)\]", r":\1*", re.sub(r"\[(\w+)\]", r":\1", d))
    return "/" + d.strip("/")


def _matcher_match(pat, path):
    parts = re.split(r"(:\w+[*+?]?)", pat)
    rx = ""
    for p in parts:
        if p.startswith(":"):
            rx += {"*": ".*", "+": ".+", "?": "[^/]*"}.get(p[-1], "[^/]+")
        else:
            rx += re.escape(p)
    return bool(re.match("^" + rx + "$", path) or re.match("^" + rx + "$", path + "/"))


SPA_ROLE = re.compile(r"(RequireAdmin|AdminRoute|AdminGuard|RoleGuard|RequireRole|allowedRoles|requiredRole|roles?\s*=|permissions?\s*=|isAdmin)")


def _imports_text(t, texts):
    """Text of local components imported by this file (one level) so guards inside a shell/provider count."""
    extra = []
    for m in re.finditer(r"from\s+[\"'](?:@/|\.{1,2}/)([^\"']+)[\"']", t):
        stem = m.group(1).strip("/")
        for f, ft in texts.items():
            if re.search(r"(^|/)%s(/index)?\.(tsx|jsx|ts|js|vue)$" % re.escape(stem), f):
                extra.append(ft)
                break
    return "\n".join(extra)


def next_routes(files):
    out = []
    texts = {f: t for f, t in files}
    mw_files = [f for f in texts if re.search(r"(^|/)(src/)?(middleware|proxy)\.(ts|js|mjs)$", f)]
    mw_paths, mw_has_auth = [], False
    for f in mw_files:
        t = texts[f]
        for m in re.finditer(r"matcher\s*:\s*\[([^\]]*)\]", t):
            mw_paths += re.findall(r"[\"'`]([^\"'`]+)[\"'`]", m.group(1))
        if re.search(r"matcher\s*:\s*[\"'`]", t):
            mw_paths += re.findall(r"matcher\s*:\s*[\"'`]([^\"'`]+)", t)
        mw_has_auth = mw_has_auth or bool(re.search(r"(cookies|session|token|auth|jwt|getToken|redirect)", t, re.I))
        if not mw_paths and mw_has_auth:
            mw_paths = ["/:path*"]
    for f, t in files:
        m = re.search(r"(?:^|/)(?:src/)?app/(.*?)(?:/)?(page|layout)\.(?:tsx|jsx|ts|js)$", f)
        pm = re.search(r"(?:^|/)(?:src/)?pages/(?!api/)(.*?)\.(?:tsx|jsx|ts|js)$", f)
        if is_test(f) or not (m or pm):
            continue
        if m:
            d, kind = m.group(1), m.group(2)
            path = _route_from_dir(d) if d else "/"
            base = re.sub(r"/[^/]*$", "", f[: f.index(m.group(2) + ".")].rstrip("/")) if d else ""
        else:
            name = pm.group(1)
            if name.startswith("_"):
                continue
            path, kind = _route_from_dir(re.sub(r"/?index$", "", name)), "page"
        # guard evidence: own file, ancestor layouts, middleware matcher
        ev = []
        public_name = bool(PUBLIC_PAGE.search(path))
        if GUARD_RE.search(t) or (not public_name and GUARD_RE.search(_imports_text(t, texts))):
            ev.append("guard logic in " + ("layout" if kind == "layout" else "page"))
        anc_dirs = f.split("/")[:-1]
        role = bool(ROLE_RE.search(t))
        for i in range(len(anc_dirs), 0, -1):
            for ext in ("tsx", "jsx", "ts", "js"):
                lf = "/".join(anc_dirs[:i]) + "/layout." + ext
                if lf in texts and lf != f:
                    if GUARD_RE.search(texts[lf]) or GUARD_RE.search(_imports_text(texts[lf], texts)):
                        ev.append("ancestor layout " + lf.split("app/", 1)[-1])
                    role = role or bool(ROLE_RE.search(texts[lf]))
        for pat in mw_paths:
            if mw_has_auth and _matcher_match(pat, path):
                ev.append("middleware matcher " + pat)
                break
        out.append({"path": path, "file": f, "framework": "Next.js", "kind": kind, "guard": "guarded" if ev else "unguarded",
                    "evidence": ", ".join(dict.fromkeys(ev)), "role_check": role,
                    "private_like": bool(PRIVATE_PATH.search(path)) and not PUBLIC_PAGE.search(path),
                    "admin_like": bool(ADMIN_PATH.search(path)), "line": 1})
    # inherit: a page is guarded if its layout chain is guarded -> already included; pages only reported
    return [r for r in out if r["kind"] == "page"], mw_files


def spa_routes(files):
    out = []
    for f, t in files:
        if is_test(f):
            continue
        # React Router JSX
        if f.endswith((".tsx", ".jsx", ".js", ".ts")) and re.search(r"<Route\b", t):
            for m in re.finditer(r"<Route\b([^>]*?)(/?)>", t, re.S):
                attrs = m.group(1)
                pm = re.search(r"path\s*=\s*[\"'{`]+([^\"'`}]+)", attrs)
                if not pm:
                    continue
                el = attrs
                if m.group(2) != "/":
                    el += t[m.end(): m.end() + 250]
                before = t[max(0, m.start() - 300): m.start()]
                ev = []
                if re.search(r"(ProtectedRoute|PrivateRoute|RequireAuth|AuthGuard|RequireAdmin|withAuth|Authenticated)", el):
                    ev.append("guard component around element")
                elif re.search(r"<(ProtectedRoute|PrivateRoute|RequireAuth|AuthGuard|RequireAdmin)[^>]*>\s*$", before):
                    ev.append("wrapped in guard component")
                path = pm.group(1)
                out.append({"path": path, "file": f, "framework": "React Router", "kind": "page",
                            "guard": "guarded" if ev else "unguarded", "evidence": ", ".join(ev),
                            "role_check": bool(SPA_ROLE.search(el + before)),
                            "private_like": bool(PRIVATE_PATH.search(path)) and not PUBLIC_PAGE.search(path),
                            "admin_like": bool(ADMIN_PATH.search(path)), "line": line_of(t, m.start())})
        # Vue Router / Angular / object-style routes
        if f.endswith((".ts", ".js", ".vue")) and re.search(r"\b(routes|Routes)\b", t):
            global_guard = bool(re.search(r"beforeEach\s*\([\s\S]{0,600}(auth|login|token|session|isLoggedIn|meta\.)", t, re.I))
            for m in re.finditer(r"\{\s*path\s*:\s*[\"'`]([^\"'`]*)[\"'`]([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}", t):
                body = m.group(2)
                ev = []
                if re.search(r"canActivate(Child)?\s*:", body):
                    ev.append("Angular canActivate")
                if re.search(r"requires(Auth|Login)\s*:\s*true|meta\s*:\s*\{[^}]*(auth|admin)", body, re.I):
                    ev.append("route meta requiresAuth" + (" + beforeEach" if global_guard else ""))
                path = m.group(1)
                out.append({"path": "/" + path.lstrip("/"), "file": f,
                            "framework": "Angular" if "canActivate" in t or "@angular" in t else "Vue Router",
                            "kind": "page", "guard": "guarded" if ev else "unguarded", "evidence": ", ".join(ev),
                            "role_check": bool(re.search(r"(roles?\s*:|permissions?\s*:|isAdmin|requiresAdmin|RoleGuard|AdminGuard)", body, re.I)),
                            "private_like": bool(PRIVATE_PATH.search(path)) and not PUBLIC_PAGE.search(path),
                            "admin_like": bool(ADMIN_PATH.search(path)), "line": line_of(t, m.start())})
    return out


def discover(files):
    files = list(files)
    routes, mw = next_routes(files)
    routes += spa_routes(files)
    routes.sort(key=lambda r: (r["file"], r["path"]))
    return routes, mw

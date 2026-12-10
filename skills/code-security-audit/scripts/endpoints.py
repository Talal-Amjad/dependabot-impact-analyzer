"""Backend endpoint discovery + authentication/authorization evidence (regex based, multi-framework).

Each endpoint: {method, path, file, line, framework, auth: protected|unprotected, evidence, role_check,
                id_param, ownership, handler_excerpt}
Frameworks: FastAPI, Flask, Django/DRF (flags), Express/Fastify/Koa, NestJS, Next.js route handlers,
Spring, ASP.NET, Laravel, Rails (controller level), Go (gin/echo/chi/fiber).
"""
import os
import re

from util import (AUTH_NAME, NOT_AUTH_NAME, ROLE_NAME, balanced, is_test, line_of, snippet, split_args)

HTTP = ("get", "post", "put", "patch", "delete", "head", "options", "all")
OWNER_RE = re.compile(r"(\bauth\b|\bctx\b|\bcurrent_?user\b|current_?user|req\.user|request\.user|ctx\.user|session|family_id|tenant|owner|"
                      r"user_id|account_id|org_id|organization|belongs|principal|claims|get_object_or_404\(.*user|"
                      r"filter\(.*user|where.*user|\.family|\.account)", re.I)
BODY_AUTH_EVIDENCE = re.compile(r"(401|403|Unauthorized|Forbidden|HTTP_401|HTTP_403|UnauthorizedException|"
                                r"AuthError|NotAuthenticated|PermissionDenied|jwt\.decode|decode_token|"
                                r"verify_token|cookies?\b|Authorization|credentials|session)", re.I)


def ep(method, path, file, line, framework, auth, evidence, role=False, body="", **kw):
    idp = bool(re.search(r"\{\w*id\w*\}|:\w*id\b|<[^>]*id>|\[\w*id\w*\]|\{\w*Id\}", path, re.I))
    d = {"method": method.upper(), "path": path or "/", "file": file, "line": line, "framework": framework,
         "auth": auth, "evidence": evidence, "role_check": role, "id_param": idp,
         "ownership": bool(OWNER_RE.search(body)) if body else None,
         "excerpt": (body or "")[:400]}
    d.update(kw)
    return d


def join(*parts):
    p = "/".join(x.strip("/") for x in parts if x and x.strip("/"))
    return "/" + p


# ============================================================================================ Python
def py_collect(files):
    funcs, aliases = {}, {}
    for f, t in files:
        if not f.endswith(".py"):
            continue
        for m in re.finditer(r"^def (\w+)\([^\n]*?:?\n((?:[ \t]+[^\n]*\n|\n)*)", t, re.M):
            funcs[m.group(1)] = m.group(0)
        for m in re.finditer(r"^(\w+)\s*=\s*Annotated\[(.*?)\]\s*$", t, re.M | re.S):
            dm = re.search(r"(?:Depends|Security)\(\s*([\w.]+)", m.group(2))
            if dm:
                aliases[m.group(1)] = dm.group(1).split(".")[-1]
    return funcs, aliases


def is_auth_dep(name, funcs):
    if NOT_AUTH_NAME.search(name) and not re.search(r"(auth|user|token|admin|permission)", name, re.I):
        return False
    if AUTH_NAME.search(name):
        return True
    body = funcs.get(name, "")
    return bool(BODY_AUTH_EVIDENCE.search(body))


def py_endpoints(files):
    out = []
    funcs, aliases = py_collect(files)
    auth_alias = {a: d for a, d in aliases.items() if is_auth_dep(d, funcs) or is_auth_dep(a, funcs)}
    role_alias = {a for a, d in aliases.items() if ROLE_NAME.search(a) or ROLE_NAME.search(d)}
    # router-level dependencies and prefixes
    router_auth, router_prefix, mount_auth, mount_prefix, global_auth = {}, {}, {}, {}, False
    for f, t in files:
        if not f.endswith(".py"):
            continue
        for m in re.finditer(r"(\w+)\s*=\s*(APIRouter|FastAPI)\(", t):
            args = t[m.end():balanced(t, m.end() - 1)]
            dep = re.search(r"dependencies\s*=\s*\[(.*?)\]", args, re.S)
            ok = bool(dep) and any(is_auth_dep(x, funcs) or x in auth_alias
                                   for x in re.findall(r"(?:Depends|Security)\(\s*([\w.]+)", dep.group(1)))
            pm = re.search(r"prefix\s*=\s*[\"']([^\"']*)", args)
            router_auth[(f, m.group(1))] = ok
            router_prefix[(f, m.group(1))] = pm.group(1) if pm else ""
            if m.group(2) == "FastAPI" and ok:
                global_auth = True
        for m in re.finditer(r"\.include_router\(\s*([\w.]+)([^)]*)\)", t):
            mod = m.group(1).split(".")[-2] if "." in m.group(1) else m.group(1)
            dep = re.search(r"dependencies\s*=\s*\[(.*?)\]", m.group(2), re.S)
            if dep and any(is_auth_dep(x, funcs) or x in auth_alias
                           for x in re.findall(r"(?:Depends|Security)\(\s*([\w.]+)", dep.group(1))):
                mount_auth[mod] = True
            pm = re.search(r"prefix\s*=\s*[\"']([^\"']*)", m.group(2))
            if pm:
                mount_prefix[mod] = pm.group(1)
    api_prefix = ""
    for f, t in files:
        m = re.search(r"include_router\(\s*\w*api\w*router\s*,\s*prefix\s*=\s*([^)]+)\)", t, re.I)
        if m:
            lit = re.search(r"[\"'](/[^\"']*)", m.group(1))
            api_prefix = lit.group(1) if lit else "/api"
    for f, t in files:
        if not f.endswith(".py") or is_test(f):
            continue
        mod = os.path.splitext(os.path.basename(f))[0]
        for m in re.finditer(r"^@(\w+)\.(get|post|put|patch|delete|head|options)\(", t, re.M):
            rv, method = m.group(1), m.group(2)
            dec_end = balanced(t, m.end() - 1)
            dargs = t[m.end():dec_end - 1]
            pm = re.match(r"\s*[\"']([^\"']*)[\"']", dargs)
            path = pm.group(1) if pm else ""
            dm = re.compile(r"\s*(?:@[^\n]*\n\s*)*(?:async\s+)?def\s+(\w+)\s*\(").search(t, dec_end)
            if not dm or dm.start() != dec_end and not t[dec_end:dm.start()].strip().startswith("@") \
                    and t[dec_end:dm.start()].strip():
                continue
            sig_end = balanced(t, dm.end() - 1)
            sig = t[dm.end():sig_end - 1]
            nxt = re.search(r"^(?:@|def |async def |class )", t[sig_end:], re.M)
            body = t[sig_end: sig_end + (nxt.start() if nxt else len(t))]
            ev, role = [], False
            dep = re.search(r"dependencies\s*=\s*\[(.*?)\]", dargs, re.S)
            if dep:
                for x in re.findall(r"(?:Depends|Security)\(\s*([\w.]+)", dep.group(1)):
                    if is_auth_dep(x, funcs) or x in auth_alias:
                        ev.append("route dependency " + x)
                        role = role or bool(ROLE_NAME.search(x))
            for a in auth_alias:
                if re.search(r"\b%s\b" % re.escape(a), sig):
                    ev.append("parameter type " + a)
                    role = role or a in role_alias
            for x in re.findall(r"(?:Depends|Security)\(\s*([\w.]+)", sig):
                if is_auth_dep(x, funcs):
                    ev.append("Depends(%s)" % x)
                    role = role or bool(ROLE_NAME.search(x))
            if router_auth.get((f, rv)) or mount_auth.get(mod) or global_auth:
                ev.append("router/app-level dependency")
            full = join(api_prefix, mount_prefix.get(mod, ""), router_prefix.get((f, rv), ""), path)
            out.append(ep(method, full, f, line_of(t, m.start()), "FastAPI",
                          "protected" if ev else "unprotected", ", ".join(dict.fromkeys(ev)), role, body,
                          func=dm.group(1), sig=sig[:300]))
        # Flask / Quart
        if not re.search(r"(?i)\b(flask|quart)\b", t):
            continue
        for m in re.finditer(r"^@(\w+)\.(route|get|post|put|patch|delete)\(\s*[\"']([^\"']*)[\"']([^\n]*)", t, re.M):
            mt = re.search(r"methods\s*=\s*\[([^\]]*)\]", m.group(4))
            methods = [x.strip(" \"'").upper() for x in mt.group(1).split(",")] if mt else \
                      ["GET" if m.group(2) == "route" else m.group(2).upper()]
            seg = re.compile(r"((?:\s*@[^\n]*\n)*)\s*def\s+(\w+)").match(t, m.end() + 1)
            decs = seg.group(1) if seg else ""
            before = t[max(0, m.start() - 400):m.start()]
            decs_all = decs + before.split("\n\n")[-1]
            ev = re.findall(r"@([\w.]*(?:login_required|jwt_required|auth_required|token_required|requires_auth|"
                            r"roles_required|roles_accepted|permission|admin_required|verify_jwt|authenticate|"
                            r"protected|require\w*))", decs_all, re.I)
            nxt = re.search(r"^(?:@|def |class )", t[m.end():], re.M)
            body = t[m.end(): m.end() + (nxt.start() if nxt else 2000)]
            if not ev and re.search(r"before_request", t) and re.search(r"before_request[\s\S]{0,400}(401|abort\(40[13])", t):
                ev = ["before_request hook"]
            for meth in methods:
                out.append(ep(meth, m.group(3), f, line_of(t, m.start()), "Flask",
                              "protected" if ev else "unprotected", ", ".join(ev),
                              any(ROLE_NAME.search(e) for e in ev), body))
    return out


# ============================================================================================ JS / TS
AUTH_MW = re.compile(r"(auth|authenticate|protect|verifyToken|isLoggedIn|ensureLoggedIn|requireUser|passport|"
                     r"jwt|guard|isAdmin|checkRole|requireRole|permission|session|bearer|withAuth|isAuthenticated|"
                     r"verify|ensureAuth|validateToken|checkAuth|acl|can\()", re.I)
INLINE_AUTH = re.compile(r"(req\.user\b|req\.auth\b|req\.session\.user|jwt\.verify|verifyToken|isAuthenticated\(|"
                         r"getServerSession|getToken\(|auth\(\)|currentUser|c\.get\(['\"]user|ctx\.state\.user|"
                         r"request\.user|res\.locals\.user)", re.I)


def js_endpoints(files):
    out = []
    mounts = []                     # (file-stem hint, protected, prefix)
    for f, t in files:
        if not f.endswith((".js", ".ts", ".mjs", ".cjs")) or is_test(f):
            continue
        for m in re.finditer(r"\b(?:app|server|api|router)\.use\(", t):
            args = split_args(t[m.end():balanced(t, m.end() - 1) - 1])
            has_auth = any(AUTH_MW.search(a) and not a.startswith(("'", '"', "`")) for a in args)
            prefix = next((a.strip("'\"`") for a in args if a[:1] in "'\"`"), "")
            for a in args:
                ident = re.sub(r"require\(['\"][^'\"]*?([\w-]+)(?:\.\w+)?['\"]\)", r"\1", a)
                if not AUTH_MW.search(a) and re.match(r"^[\w.-]+$", ident):
                    mounts.append((ident.lower(), has_auth, prefix))
    for f, t in files:
        if not f.endswith((".js", ".jsx", ".ts", ".mjs", ".cjs")) or is_test(f):
            continue
        stem = re.sub(r"[^a-z]", "", os.path.splitext(os.path.basename(f))[0].lower())
        mount = next(((p, pf) for (i, p, pf) in ((re.sub(r"[^a-z]", "", i), p, pf) for (i, p, pf) in mounts)
                      if i and stem and (i.startswith(stem) or stem.startswith(i)) and i != "router"), None)
        use_marks = []
        for m in re.finditer(r"\b(\w+)\.use\(\s*([^)]*)\)", t):
            args = split_args(m.group(2))
            if args and AUTH_MW.search(args[0]) and not args[0][:1] in "'\"`":
                use_marks.append((m.start(), "/"))
            elif len(args) > 1 and args[0][:1] in "'\"`" and any(AUTH_MW.search(a) for a in args[1:]):
                use_marks.append((m.start(), args[0].strip("'\"`")))
        for m in re.finditer(r"\b(\w+)\.(get|post|put|patch|delete|all)\(\s*([\"'`])(/[^\"'`]*|\*)\3\s*,?", t):
            if m.group(1) in ("axios", "supertest", "request", "client", "cy", "localStorage", "Cookies",
                              "searchParams", "params", "headers", "map", "cache", "http", "https"):
                continue
            open_i = t.index("(", m.start() + len(m.group(1)))
            args = split_args(t[open_i + 1: balanced(t, open_i) - 1])
            if len(args) < 2:
                continue
            mw, handler = args[1:-1], args[-1]
            ev = [a[:40] for a in mw if AUTH_MW.search(a) and not a.lstrip().startswith(("(", "async", "function"))]
            pos = m.start()
            for (p, pre) in use_marks:
                if p < pos and (pre == "/" or m.group(4).startswith(pre)):
                    ev.append("router.use(auth)")
                    break
            if not ev and mount and mount[0]:
                ev.append("mounted behind auth middleware")
            if not ev and INLINE_AUTH.search(handler):
                ev.append("inline auth check in handler")
            prefix = mount[1] if mount else ""
            out.append(ep(m.group(2), join(prefix, m.group(4)), f, line_of(t, m.start()), "Express/Fastify/Koa",
                          "protected" if ev else "unprotected", ", ".join(dict.fromkeys(ev)),
                          any(ROLE_NAME.search(e) for e in ev) or bool(ROLE_NAME.search(handler[:300])), handler))
        # NestJS
        if "@Controller" in t:
            global_guard = bool(re.search(r"APP_GUARD", "".join(x for _, x in files if x.endswith(".ts"))))
            for cm in re.finditer(r"((?:@\w+(?:\([^)]*\))?\s*)*)@Controller\(\s*([\"'`]?)([^\"'`)]*)\2\s*\)"
                                  r"((?:\s*@\w+(?:\([^)]*\))?)*)\s*export\s+class\s+(\w+)", t):
                cls_decs = cm.group(1) + cm.group(4)
                cls_guard = bool(re.search(r"@UseGuards\(", cls_decs))
                cls_public = bool(re.search(r"@(Public|AllowAnonymous|SkipAuth)\(", cls_decs))
                body_start = cm.end()
                for mm in re.finditer(r"((?:\s*@\w+(?:\([^)]*\))?)*)\s*@(Get|Post|Put|Patch|Delete|All)\(\s*"
                                      r"([\"'`]?)([^\"'`)]*)\3\s*\)((?:\s*@\w+(?:\([^)]*\))?)*)\s*(?:async\s+)?(\w+)\(",
                                      t[body_start:]):
                    decs = mm.group(1) + mm.group(5)
                    public = cls_public or bool(re.search(r"@(Public|AllowAnonymous|SkipAuth)\(", decs))
                    ev = []
                    if re.search(r"@UseGuards\(", decs):
                        ev.append("@UseGuards on method")
                    if cls_guard:
                        ev.append("@UseGuards on controller")
                    if global_guard and not public:
                        ev.append("global APP_GUARD")
                    role = bool(re.search(r"@(Roles|Permissions|RequirePermissions|Scopes)\(", decs + cls_decs))
                    out.append(ep(mm.group(2), join(cm.group(3), mm.group(4)), f,
                                  line_of(t, body_start + mm.start()), "NestJS",
                                  "protected" if ev and not public else "unprotected",
                                  ", ".join(ev) if not public else "marked @Public", role,
                                  t[body_start + mm.end(): body_start + mm.end() + 600], public_marked=public))
    return out


def next_route_handlers(files):
    out = []
    for f, t in files:
        m = re.search(r"(?:^|/)(?:src/)?app/(.*)/route\.(?:ts|js|tsx|jsx)$", f)
        pg = re.search(r"(?:^|/)(?:src/)?pages/api/(.*)\.(?:ts|js)$", f)
        if not (m or pg) or is_test(f):
            continue
        path = re.sub(r"\([^/]*\)/?", "", (m.group(1) if m else "api/" + pg.group(1)))
        path = "/" + re.sub(r"\[\.\.\.(\w+)\]", r"{\1}", re.sub(r"\[(\w+)\]", r"{\1}", path))
        methods = re.findall(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b", t) or \
            (["ANY"] if pg else [])
        ev = re.findall(r"(getServerSession|getToken|auth\(\)|currentUser|withAuth|requireAuth|verifyToken|"
                        r"jwtVerify|jwt\.verify|cookies\(\)\.get|headers\(\)\.get\(['\"]authorization|"
                        r"req\.headers\.authorization|clerkClient|getSession|supabase\.auth\.getUser|"
                        r"session)", t, re.I)
        for meth in methods:
            out.append(ep(meth, path, f, 1, "Next.js route handler", "protected" if ev else "unprotected",
                          ", ".join(dict.fromkeys(e if isinstance(e, str) else e[0] for e in ev))[:80],
                          bool(re.search(ROLE_NAME, t)), t[:600]))
    return out


# ============================================================================================ JVM / .NET
def java_endpoints(files):
    out = []
    all_t = "\n".join(t for f, t in files if f.endswith((".java", ".kt")))
    global_secure = bool(re.search(r"anyRequest\(\)\s*\.\s*authenticated\(\)|authenticated\(\)", all_t))
    permit = re.findall(r"(?:requestMatchers|antMatchers|mvcMatchers)\(([^)]*)\)\s*\.\s*permitAll", all_t)
    permit_paths = [p.strip(" \"'") for g in permit for p in g.split(",")]
    for f, t in files:
        if not f.endswith((".java", ".kt")) or is_test(f) or "Mapping" not in t:
            continue
        cls = re.search(r"((?:@\w+(?:\([^)]*\))?\s*)*)(?:public\s+)?(?:open\s+)?class\s+\w+", t)
        cdec = cls.group(1) if cls else ""
        base = re.search(r"@RequestMapping\(\s*(?:value\s*=\s*)?[\"']([^\"']*)", cdec)
        cls_sec = bool(re.search(r"@(PreAuthorize|Secured|RolesAllowed)", cdec))
        for m in re.finditer(r"((?:\s*@\w+(?:\([^)]*\))?)*)\s*@(Get|Post|Put|Patch|Delete|Request)Mapping"
                             r"(?:\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*[\"']([^\"']*)[\"'][^)]*\))?", t):
            decs = m.group(1)
            ev = []
            if re.search(r"@(PreAuthorize|Secured|RolesAllowed)", decs):
                ev.append("method security annotation")
            if cls_sec:
                ev.append("class security annotation")
            path = join(base.group(1) if base else "", m.group(3) or "")
            pub = any(re.fullmatch(re.sub(r"\*\*?", ".*", p), path) for p in permit_paths if p)
            if not ev and global_secure and not pub:
                ev.append("global HttpSecurity rule (authenticated)")
            role = bool(re.search(r"(hasRole|hasAuthority|ROLE_|@Secured|@RolesAllowed)", decs + cdec))
            out.append(ep("GET" if m.group(2) == "Request" else m.group(2), path, f, line_of(t, m.start()),
                          "Spring", "protected" if ev else "unprotected", ", ".join(ev), role,
                          t[m.end(): m.end() + 500], permit_all=pub))
    return out


def dotnet_endpoints(files):
    out = []
    for f, t in files:
        if not f.endswith(".cs") or is_test(f):
            continue
        for cm in re.finditer(r"((?:\s*\[[^\]]+\])*)\s*public\s+(?:sealed\s+)?class\s+(\w+)\s*:\s*\w*Controller", t):
            cdec = cm.group(1)
            rt = re.search(r"\[Route\(\s*\"([^\"]*)\"", cdec)
            cname = cm.group(2).replace("Controller", "")
            base = (rt.group(1) if rt else "").replace("[controller]", cname.lower())
            c_auth = "[Authorize" in cdec
            for m in re.finditer(r"((?:\s*\[[^\]]+\])+)\s*public\s+[^\n(]*?(\w+)\s*\(", t[cm.end():]):
                decs = m.group(1)
                hm = re.search(r"\[Http(Get|Post|Put|Patch|Delete)(?:\(\s*\"([^\"]*)\")?", decs)
                if not hm:
                    continue
                anon = "[AllowAnonymous" in decs
                ev = []
                if "[Authorize" in decs:
                    ev.append("[Authorize] on action")
                if c_auth:
                    ev.append("[Authorize] on controller")
                role = bool(re.search(r"\[Authorize\([^)]*(Roles|Policy)", decs + cdec))
                out.append(ep(hm.group(1), join(base, hm.group(2) or ""), f, line_of(t, cm.end() + m.start()),
                              "ASP.NET", "protected" if ev and not anon else "unprotected",
                              ", ".join(ev) if not anon else "[AllowAnonymous]", role,
                              t[cm.end() + m.end(): cm.end() + m.end() + 500]))
        for m in re.finditer(r"\.Map(Get|Post|Put|Patch|Delete)\(\s*\"([^\"]*)\"", t):
            stmt = t[m.start(): t.find(";", m.start()) + 1]
            ok = "RequireAuthorization" in stmt
            out.append(ep(m.group(1), m.group(2), f, line_of(t, m.start()), "ASP.NET minimal API",
                          "protected" if ok else "unprotected", "RequireAuthorization()" if ok else "", False, stmt))
    return out


# ============================================================================================ PHP / Ruby / Go
def php_endpoints(files):
    out = []
    for f, t in files:
        if not (f.endswith(".php") and re.search(r"(^|/)routes/", f)) or is_test(f):
            continue
        regions = []
        for m in re.finditer(r"Route::(?:middleware|group)\(([^;]*?)\)\s*->\s*group\(\s*function", t) or []:
            pass
        for m in re.finditer(r"Route::(?:middleware\(([^)]*)\)|group\(\[([^\]]*)\]\s*,)", t):
            guard = (m.group(1) or m.group(2) or "")
            if re.search(r"auth|sanctum|jwt|passport|admin|can:", guard):
                fn = t.find("function", m.end())
                bo = t.find("{", fn) if fn != -1 else -1
                if bo != -1:
                    regions.append((bo, balanced(t, bo, "{", "}"), guard))
        for m in re.finditer(r"Route::(get|post|put|patch|delete|any|match|resource|apiResource)\(\s*"
                             r"(?:\[[^\]]*\]\s*,\s*)?[\"']([^\"']*)[\"']([^;]*);", t):
            ev = []
            if re.search(r"->middleware\([^)]*(auth|sanctum|jwt|passport|can:|admin)", m.group(3)):
                ev.append("route middleware")
            for (a, b, g) in regions:
                if a < m.start() < b:
                    ev.append("group middleware " + g.strip()[:40])
            meth = "ANY" if m.group(1) in ("any", "match", "resource", "apiResource") else m.group(1).upper()
            out.append(ep(meth, "/" + m.group(2).lstrip("/"), f, line_of(t, m.start()), "Laravel",
                          "protected" if ev else "unprotected", ", ".join(ev),
                          bool(re.search(r"admin|can:|role", "".join(ev), re.I)), m.group(3)))
    return out


def go_endpoints(files):
    out = []
    for f, t in files:
        if not f.endswith(".go") or is_test(f):
            continue
        prot = {}
        for m in re.finditer(r"(\w+)\s*:?=\s*\w+\.(?:Group|Route)\(\s*\"([^\"]*)\"([^)]*)\)", t):
            prot[m.group(1)] = (AUTH_MW.search(m.group(3)) is not None, m.group(2))
        for m in re.finditer(r"(\w+)\.Use\(([^)]*)\)", t):
            if AUTH_MW.search(m.group(2)):
                prot[m.group(1)] = (True, prot.get(m.group(1), (False, ""))[1])
        for m in re.finditer(r"\b(\w+)\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Handle|HandleFunc)\(\s*"
                             r"\"(/[^\"]*)\"([^\n]*)", t):
            pv = prot.get(m.group(1), (False, ""))
            inline = AUTH_MW.search(m.group(4)) is not None
            ev = ["group/router middleware"] if pv[0] else (["inline middleware"] if inline else [])
            out.append(ep("ANY" if m.group(2) in ("Handle", "HandleFunc") else m.group(2), join(pv[1], m.group(3)), f,
                          line_of(t, m.start()), "Go", "protected" if ev else "unprotected", ", ".join(ev),
                          False, m.group(4)))
    return out


def rails_findings(files):
    app_auth = any(re.search(r"before_action\s+:(authenticate|require_login|authorize)", t)
                   for f, t in files if f.endswith("application_controller.rb"))
    out = []
    for f, t in files:
        if f.endswith("_controller.rb") and "application_controller" not in f and not is_test(f):
            own = bool(re.search(r"before_action\s+:(authenticate|require_login|authorize|admin)", t))
            skip = re.findall(r"skip_before_action\s+:(\w+)([^\n]*)", t)
            for name, rest in skip:
                if re.match(r"(authenticate|require_login|authorize|verify_authenticity)", name):
                    out.append({"file": f, "name": name, "rest": rest.strip(), "app_auth": app_auth, "own": own})
    return {"app_level_auth": app_auth, "skips": out,
            "has_rails": any(f.endswith("routes.rb") for f, _ in files)}


def discover(files):
    files = list(files)
    eps = []
    eps += py_endpoints(files)
    eps += js_endpoints(files)
    eps += next_route_handlers(files)
    eps += java_endpoints(files)
    eps += dotnet_endpoints(files)
    eps += php_endpoints(files)
    eps += go_endpoints(files)
    seen, uniq = set(), []
    for e in eps:
        k = (e["method"], e["path"], e["file"], e["line"])
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    uniq.sort(key=lambda e: (e["file"], e["line"]))
    return uniq, rails_findings(files)

"""Shared helpers for the code security audit (standard library only)."""
import os
import re

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next", ".nuxt",
             "target", "vendor", "bin", "obj", ".gradle", ".idea", ".vscode", "coverage", ".mypy_cache",
             ".pytest_cache", ".ruff_cache", ".turbo", "site-packages", "Pods", ".dart_tool", ".terraform"}
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".java", ".kt", ".cs", ".php",
            ".rb", ".go", ".rs", ".dart", ".swift", ".html", ".yml", ".yaml", ".json", ".toml", ".ini", ".env",
            ".cfg", ".conf", ".properties", ".xml", ".gradle", ".sh", ".tf"}
MAX_BYTES = 800_000
TEST_RE = re.compile(r"(^|/)(tests?|__tests__|spec|specs|e2e|cypress|fixtures?|mocks?|__mocks__|examples?|docs?)(/|$)|"
                     r"(\.|_)(test|spec)\.\w+$|(^|/)test_[^/]*$|conftest\.py$", re.I)


def is_test(path):
    return bool(TEST_RE.search(path))


def iter_files(root):
    """Yield (relpath, text) for source/config files, sorted for deterministic output."""
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            ext = os.path.splitext(fn)[1].lower()
            if ext not in CODE_EXT and not fn.startswith(".env") and fn not in ("Dockerfile", "Gemfile"):
                continue
            p = os.path.join(dp, fn)
            try:
                if os.path.getsize(p) > MAX_BYTES or fn.endswith((".min.js", ".lock", "package-lock.json")):
                    continue
                with open(p, encoding="utf-8", errors="replace") as fh:
                    yield os.path.relpath(p, root).replace(os.sep, "/"), fh.read()
            except OSError:
                continue


def line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def snippet(text, idx, width=110):
    s = text.rfind("\n", 0, idx) + 1
    e = text.find("\n", idx)
    return text[s:e if e != -1 else len(text)].strip()[:width]


def balanced(text, open_idx, o="(", c=")"):
    """Return index just past the bracket matching text[open_idx] (string-aware, best effort)."""
    depth, i, n, q = 0, open_idx, len(text), None
    while i < n:
        ch = text[i]
        if q:
            if ch == "\\":
                i += 1
            elif ch == q:
                q = None
        elif ch in "\"'`":
            q = ch
        elif ch == o:
            depth += 1
        elif ch == c:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def split_args(s):
    """Split a call's argument text on top-level commas."""
    out, depth, cur, q = [], 0, [], None
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            continue
        if ch in "\"'`":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


# ---- classification vocab ------------------------------------------------------------------------
AUTH_NAME = re.compile(r"(auth|user|current|token|session|permission|role|admin|login|credential|device|api_?key|"
                       r"bearer|jwt|principal|identity|owner|member|account|verify|guard|protect|secure|"
                       r"require|passport|oauth|isloggedin|ensure|acl|policy|scope|tenant)", re.I)
NOT_AUTH_NAME = re.compile(r"(db|database|settings|config|limiter|rate|logger|log|cache|redis|pagination|filter|"
                           r"query|locale|lang|client_ip|request_id|background|template|storage|mailer|email_service)", re.I)
ROLE_NAME = re.compile(r"(admin|role|permission|superuser|is_staff|staff|owner_only|policy|rbac|scope|"
                       r"manager|can_|has_perm|authorize\(|hasRole|hasAuthority|isAdmin)", re.I)
PUBLIC_PATH = re.compile(r"(login|log-in|signin|sign-in|register|signup|sign-up|logout|forgot|reset-?password|"
                         r"verify|resend|health|live|ready|ping|status|version|docs|openapi|swagger|redoc|static|"
                         r"favicon|robots|callback|oauth|csrf|public|token/refresh|refresh|sitemap|manifest|"
                         r"unsubscribe|contact|^/$)", re.I)
ADMIN_PATH = re.compile(r"(^|/)(admin|administrator|superuser|internal|manage|management|backoffice|staff|root|"
                        r"debug|actuator|metrics|console|impersonate|sudo)(/|$|-|_)", re.I)
SENSITIVE_PATH = re.compile(r"(user|account|profile|password|billing|payment|invoice|order|customer|member|"
                            r"settings|admin|export|download|report|key|secret|token|upload|message|child|family|"
                            r"device|document|file|record|patient|employee|salary|subscription)", re.I)

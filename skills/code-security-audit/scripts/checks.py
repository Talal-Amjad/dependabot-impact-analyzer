"""Standard security checks (pattern based). Every rule yields findings with file:line, CWE and fix advice."""
import re

from util import balanced, is_test, line_of, snippet

CODE = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".java", ".kt", ".cs", ".php", ".rb",
        ".go", ".html", ".dart", ".swift")
CONFIG = (".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml", ".env", ".tf", ".gradle")
PLACEHOLDER = re.compile(r"(change.?me|your[-_ ]|example|xxx+|<[^>]+>|\$\{|\{\{|process\.env|os\.environ|getenv|"
                         r"env\(|dummy|placeholder|sample|todo|fixme|secret_here|\*{3,}|replace|insert|none|null|"
                         r"false|true|^test|^password$|^secret$|^token$)", re.I)


def F(sev, cat, title, file, line, excerpt, why, fix, conf="medium", cwe="", owasp=""):
    return {"severity": sev, "category": cat, "title": title, "file": file, "line": line,
            "excerpt": excerpt, "why": why, "fix": fix, "confidence": conf, "cwe": cwe, "owasp": owasp}


def mask(s):
    s = s.strip()
    return (s[:3] + "…" + "*" * 4) if len(s) > 6 else "****"


# (regex, severity, category, title, why, fix, cwe, owasp, confidence, applies_to_tests)
LINE_RULES = [
    (r"AKIA[0-9A-Z]{16}", "critical", "Secrets", "AWS access key in source", "Anyone with repo access can use this key.",
     "Revoke the key now, rotate it, load credentials from the environment or a secrets manager.", "CWE-798", "A07", "high"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", "critical", "Secrets", "Private key committed",
     "A committed private key must be treated as compromised.", "Remove it from history, rotate the key pair, store keys in a secrets manager.",
     "CWE-321", "A02", "high"),
    (r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", "critical", "Secrets", "GitHub token in source", "The token grants repo access to whoever reads it.",
     "Revoke it in GitHub settings and use a credential manager or CI secrets.", "CWE-798", "A07", "high"),
    (r"\b[rs]k_live_[0-9a-zA-Z]{20,}", "critical", "Secrets", "Stripe live secret key in source", "Allows charging and refunding customers.",
     "Roll the key in the Stripe dashboard and read it from the environment.", "CWE-798", "A07", "high"),
    (r"\bxox[baprs]-[0-9A-Za-z-]{20,}", "high", "Secrets", "Slack token in source", "Gives access to the Slack workspace.",
     "Revoke and rotate; keep tokens in secret storage.", "CWE-798", "A07", "high"),
    (r"\bAIza[0-9A-Za-z_\-]{35}\b", "medium", "Secrets", "Google API key in source", "Key may be abusable unless restricted.",
     "Restrict the key by referrer/IP/API and move it out of source if it is a server key.", "CWE-798", "A07", "medium"),
    (r"\.execute\(\s*f[\"']|\.execute\(\s*[\"'][^\"']*[\"']\s*(%|\+)|\.execute\(\s*[\"'][^\"']*[\"']\s*\.format\(", "high",
     "Injection", "SQL built from string formatting", "User input reaching this query can change its meaning (SQL injection).",
     "Use parameterised queries / bound parameters or the ORM's query builder.", "CWE-89", "A03", "medium"),
    (r"(?:query|execute|raw)\(\s*`[^`]*\$\{", "high", "Injection", "SQL built with template string interpolation",
     "Interpolated values are not escaped, so input can inject SQL.", "Use placeholders (`$1`, `?`) with a values array.", "CWE-89", "A03", "medium"),
    (r"(?:createQuery|prepareStatement|executeQuery)\(\s*\"[^\"]*\"\s*\+", "high", "Injection", "SQL built by string concatenation (Java)",
     "Concatenated input can inject SQL.", "Use PreparedStatement parameters or named query parameters.", "CWE-89", "A03", "medium"),
    (r"\bos\.system\(|subprocess\.\w+\([^)]*shell\s*=\s*True|\bchild_process\.exec\(|\bRuntime\.getRuntime\(\)\.exec\(|"
     r"\bProcess\.Start\(", "high", "Injection", "Shell command execution", "If any part of the command comes from input this is command injection.",
     "Avoid the shell: pass an argument list (`subprocess.run([...])`, `execFile`) and validate inputs against an allow-list.", "CWE-78", "A03", "medium"),
    (r"\beval\(|\bnew Function\(|\bexec\(\s*(?:request|req|input|f[\"'])", "high", "Injection", "Dynamic code evaluation",
     "Evaluating strings as code allows code injection if input can reach it.", "Remove eval/exec; parse data with a safe parser (JSON, ast.literal_eval).", "CWE-95", "A03", "medium"),
    (r"\bpickle\.loads?\(|\bmarshal\.loads?\(|\bObjectInputStream\(|\bBinaryFormatter\b|\bunserialize\(", "high", "Injection",
     "Unsafe deserialization", "Deserializing untrusted data can execute code.", "Use JSON or a schema-validated format; never unpickle untrusted data.", "CWE-502", "A08", "medium"),
    (r"\byaml\.load\((?![^)]*(SafeLoader|safe_load))", "medium", "Injection", "yaml.load without SafeLoader",
     "Default loader can construct arbitrary objects.", "Use `yaml.safe_load`.", "CWE-502", "A08", "high"),
    (r"dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\(|\bv-html\b|\|\s*safe\b|\bmark_safe\(|"
     r"bypassSecurityTrust|\{!!\s*\$", "medium", "XSS", "Raw HTML rendering", "Unsanitised content rendered as HTML enables cross-site scripting.",
     "Render text, or sanitise with a vetted library (DOMPurify) and review the data source.", "CWE-79", "A03", "medium"),
    (r"\b(?:sendFile|send_file|send_from_directory)\(\s*(?:req|request)[.\w\[\]'\"]*", "high", "Injection", "File served from request-controlled path",
     "Path traversal could expose arbitrary files.", "Resolve against a fixed base dir and reject paths that escape it.", "CWE-22", "A01", "medium"),
    (r"createCipher\(|\bDES\b|\"AES/ECB|MODE_ECB|\bRC4\b", "medium", "Crypto", "Weak or deprecated cipher/mode",
     "ECB/DES/RC4/createCipher do not provide modern confidentiality guarantees.", "Use AES-GCM or ChaCha20-Poly1305 via a vetted library.", "CWE-327", "A02", "medium"),
    (r"(?:hashlib\.(?:md5|sha1)|createHash\(\s*[\"'](?:md5|sha1)|MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|md5\(|sha1\()",
     "low", "Crypto", "MD5/SHA-1 used", "Fine for checksums but unsafe for passwords or signatures.",
     "Use bcrypt/argon2/scrypt for passwords and SHA-256+ for integrity.", "CWE-328", "A02", "low"),
    (r"(?:Math\.random|random\.(?:random|randint|choice)|rand\()[^\n]*(?:token|otp|secret|password|reset|code|nonce)|"
     r"(?:token|otp|secret|password|reset|code|nonce)[^\n]*(?:Math\.random|random\.(?:random|randint|choice))",
     "medium", "Crypto", "Non-cryptographic randomness for a security value", "Predictable values can be guessed.",
     "Use `secrets` (Python), `crypto.randomBytes` (Node) or `SecureRandom`.", "CWE-338", "A02", "medium"),
    (r"algorithms\s*=\s*\[[^\]]*[\"']none[\"']|verify_signature[\"']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|"
     r"ignoreExpiration\s*:\s*true", "critical", "Authentication", "JWT signature/expiry verification disabled",
     "Attackers can forge tokens or reuse expired ones.", "Always verify signature and expiry with a pinned algorithm list.", "CWE-347", "A07", "high"),
    (r"jwt\.sign\([^)]*,\s*[\"'][^\"']{6,}[\"']|jwt\.encode\([^)]*,\s*[\"'][^\"']{6,}[\"']|JWT_SECRET\w*\s*=\s*[\"'][^\"']{6,}[\"']",
     "high", "Authentication", "JWT signing secret hard-coded", "Anyone who reads the code can mint valid tokens for any user.",
     "Load the signing key from a secret store/environment, rotate it, and invalidate existing tokens.", "CWE-798", "A07", "medium"),
    (r"allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]|AllowAnyOrigin\(\)|Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|"
     r"origin\s*:\s*[\"']\*[\"']", "medium", "Configuration", "CORS allows any origin",
     "Any website can call the API from a visitor's browser (dangerous if credentials are allowed).",
     "List the exact trusted origins; never combine `*` with credentials.", "CWE-942", "A05", "medium"),
    (r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|"
     r"ServerCertificateValidationCallback\s*=|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)", "high", "Transport",
     "TLS certificate verification disabled", "Allows man-in-the-middle attacks.", "Remove the override and trust a proper CA bundle.", "CWE-295", "A02", "medium"),
    (r"^\s*DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|APP_DEBUG\s*=\s*true", "medium", "Configuration", "Debug mode enabled",
     "Debug mode leaks stack traces and can expose a code-execution console.", "Drive debug from the environment and keep it off in production.", "CWE-489", "A05", "medium"),
    (r"ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*[\"']", "medium", "Configuration", "ALLOWED_HOSTS wildcard", "Enables Host-header attacks.",
     "List the real hostnames.", "CWE-20", "A05", "medium"),
    (r"@csrf_exempt|csrf\(\)\s*\.\s*disable|\.csrf\(\s*\w*\s*->\s*\w+\.disable|WTF_CSRF_ENABLED\s*=\s*False|csrf\.disable\(\)", "medium",
     "Configuration", "CSRF protection disabled", "State-changing requests can be forged from other sites for cookie-authenticated apps.",
     "Keep CSRF protection on for cookie sessions (or use SameSite cookies plus tokens).", "CWE-352", "A01", "medium"),
    (r"localStorage\.setItem\(\s*[\"'](?:token|jwt|access_?token|auth\w*|id_token|refresh_?token)[\"']", "medium", "Data exposure",
     "Auth token stored in localStorage", "Any XSS can read and steal the token.", "Prefer HttpOnly, Secure, SameSite cookies for session tokens.",
     "CWE-922", "A02", "high"),
    (r"(?:log|logger|logging|console|print|println|Log)\w*[.(][^\n]*(?:password|passwd|secret|authorization|api_?key|token)[^\n]*",
     "low", "Data exposure", "Possible sensitive value written to logs", "Logs are often widely readable and retained.",
     "Redact secrets before logging.", "CWE-532", "A09", "low"),
    (r"traceback\.format_exc\(\)|err\.stack|e\.printStackTrace\(\)|\.getStackTrace\(", "low", "Data exposure",
     "Stack trace handling", "If a stack trace is returned to clients it leaks internals.", "Return generic errors to clients, log details server-side.", "CWE-209", "A05", "low"),
]
RULES = [(re.compile(r[0], re.I if r[0].startswith(("(?:hashlib", "dangerously")) else 0),) + r[1:] for r in LINE_RULES]

SECRET_ASSIGN = re.compile(r"(?i)\b([\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|"
                           r"private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret)[\w.-]*)\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']")


URL_CRED = re.compile(r"\b[a-z][a-z0-9+.-]*://([^\s:/@\"'`<>{}$]+):([^\s@\"'`<>{}$]{4,})@[\w.-]+")
KEY_ASSIGN = re.compile(r"(?i)\b([\w.-]*_?key)\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=]{16,})[\"']")


def scan_lines(files):
    out = []
    for f, t in files:
        low = f.lower()
        if not low.endswith(CODE) and not low.endswith(CONFIG):
            continue
        testy = is_test(f)
        for rx, sev, cat, title, why, fix, cwe, owasp, conf in RULES:
            if testy and cat != "Secrets":
                continue
            if low.endswith(CONFIG) and cat not in ("Secrets", "Configuration"):
                continue
            for m in rx.finditer(t):
                line_start = t.rfind("\n", 0, m.start()) + 1
                ln = t[line_start: t.find("\n", m.start()) if t.find("\n", m.start()) != -1 else len(t)]
                if re.match(r"\s*(#|//|\*|/\*)", ln):
                    continue
                if f.endswith((".md", ".rst")):
                    continue
                if cat == "Crypto" and "MD5/SHA-1" in title and not re.search(r"pass|auth|sign|token", t[max(0, m.start() - 200): m.end() + 200], re.I):
                    sev = "info"
                exc = mask(m.group(0)) if cat == "Secrets" else ln.strip()[:120]
                if "secret" in title.lower() or "credential" in title.lower():
                    exc = re.sub(r"([\"'])([^\"'\n]{6,})\1", lambda q: q.group(1) + mask(q.group(2)) + q.group(1), exc)
                out.append(F(sev, cat, title, f, line_of(t, m.start()), exc, why, fix, conf, cwe, owasp))
        # hard-coded credentials (assignment form)
        if not testy and not f.lower().endswith((".example", ".sample", ".md")) and ".env.example" not in f:
            for m in SECRET_ASSIGN.finditer(t):
                val = m.group(2)
                if PLACEHOLDER.search(val) or PLACEHOLDER.search(m.group(0)) or re.match(r"^[A-Z_]+$", val) \
                        or re.match(r"^[a-z][a-z0-9_.:-]*$", val) and len(val) < 24 and "-" not in val:
                    continue
                line_start = t.rfind("\n", 0, m.start()) + 1
                ln = t[line_start: t.find("\n", m.start())]
                if re.match(r"\s*(#|//|\*)", ln) or re.search(r"(type|Type)\b.*=\s*['\"](password|text)", ln):
                    continue
                if re.search(r"[\[\(]\s*[\"']?%s" % re.escape(m.group(1)), ln):
                    continue
                demo = bool(re.search(r"(demo|seed|example|sample|fixture|dev)", m.group(1) + " " + f, re.I))
                out.append(F("low" if demo else "high", "Secrets", "Hard-coded credential: " + m.group(1), f, line_of(t, m.start()),
                             "%s = %s" % (m.group(1), mask(val)),
                             "A secret in source is exposed to everyone with repo access and persists in git history.",
                             "Move it to environment variables / a secrets manager, rotate the value, and purge it from history.",
                             "low", "CWE-798", "A07"))
        # credentials embedded in connection URLs (postgres://user:pass@host)
        if not testy and not f.lower().endswith((".example", ".sample", ".md")) and ".env.example" not in f:
            for m in URL_CRED.finditer(t):
                pw = m.group(2)
                if PLACEHOLDER.search(pw) or pw.lower() in ("password", "pass", "user", "secret", "postgres", "root", "changeme"):
                    continue
                line_start = t.rfind("\n", 0, m.start()) + 1
                ln = t[line_start: t.find("\n", m.start())]
                if re.match(r"\s*(#|//|\*)", ln):
                    continue
                host = m.group(0).rsplit("@", 1)[1]
                local = host in ("localhost", "127.0.0.1", "0.0.0.0") or "." not in host or pw == m.group(1)
                out.append(F("low" if local else "high", "Secrets",
                             "Development credentials in a connection URL (confirm not used in production)" if local
                             else "Credentials embedded in a connection URL", f, line_of(t, m.start()),
                             "%s://%s:%s@…" % (m.group(0).split("://")[0], m.group(1), mask(pw)),
                             "Anyone with repo access can use this database/service login, and it stays in git history.",
                             "Move the URL to an environment variable or secret manager, rotate the password, purge it from history.",
                             "medium", "CWE-798", "A07"))
            for m in KEY_ASSIGN.finditer(t):
                val = m.group(2)
                if PLACEHOLDER.search(val) or PLACEHOLDER.search(m.group(0)) or not (re.search(r"\d", val) and re.search(r"[A-Za-z]", val)):
                    continue
                line_start = t.rfind("\n", 0, m.start()) + 1
                ln = t[line_start: t.find("\n", m.start())]
                if re.match(r"\s*(#|//|\*)", ln) or any(x.get("line") == line_of(t, m.start()) and x["file"] == f for x in out):
                    continue
                out.append(F("medium", "Secrets", "Possible hard-coded key: " + m.group(1), f, line_of(t, m.start()),
                             "%s = %s" % (m.group(1), mask(val)),
                             "Long random-looking value assigned to a *_KEY variable; if it is a real key it is exposed to everyone with repo access.",
                             "Confirm; if real, move to env/secret storage, rotate it and purge git history.", "low", "CWE-798", "A07"))
    return out


def env_files(files, tracked_names):
    out = []
    for f, t in files:
        base = f.rsplit("/", 1)[-1]
        if re.match(r"^\.env(\.(local|production|prod|staging|development|dev))?$", base):
            vals = [ln for ln in t.splitlines() if re.match(r"\s*[A-Za-z_]\w*\s*=\s*\S+", ln) and not ln.strip().startswith("#")]
            if vals:
                out.append(F("high", "Secrets", "Environment file committed to the repository", f, 1,
                             "%d KEY=value lines (values hidden)" % len(vals),
                             "Committed .env files normally contain real credentials that stay in git history.",
                             "Remove it from git, add it to .gitignore, rotate every secret it contained, keep a values-free .env.example.",
                             "high", "CWE-540", "A05"))
    return out


def cookies(files):
    out = []
    for f, t in files:
        if is_test(f) or not f.endswith((".py", ".js", ".ts", ".tsx", ".java", ".cs", ".php")):
            continue
        for m in re.finditer(r"\b(?:set_cookie|\.cookie|setCookie|cookies\(\)\.set|new Cookie|Response\.Cookies\.Append)\(", t):
            call = t[m.start(): balanced(t, m.end() - 1)]
            if re.search(r"(?:delete|clear|remove)", call[:40], re.I):
                continue
            miss = [n for n, rx in (("HttpOnly", r"http_?only"), ("Secure", r"secure"), ("SameSite", r"same_?site")) if not re.search(rx, call, re.I)]
            if miss and len(call) > 12:
                out.append(F("medium", "Configuration", "Cookie set without " + "/".join(miss), f, line_of(t, m.start()),
                             call.replace("\n", " ")[:110],
                             "Cookies without HttpOnly are readable by scripts; without Secure they travel over HTTP; without SameSite they are sent cross-site.",
                             "Set httponly=True, secure=True (in production) and samesite='lax' or 'strict' for session cookies.",
                             "low", "CWE-1004", "A05"))
    return out


def open_redirect(files):
    out = []
    for f, t in files:
        if is_test(f) or not f.endswith((".ts", ".tsx", ".js", ".jsx", ".py", ".vue")):
            continue
        for m in re.finditer(r"(?:searchParams\.get|query\.get|args\.get|req\.query\.|params\.get)\(?[\"']?(next|redirect|returnUrl|return_to|callbackUrl|continue)[\"']?", t):
            window = t[max(0, m.start() - 250): m.end() + 450]
            if re.search(r"(redirect|replace|push|location|navigate)", window, re.I) and \
               not re.search(r"startsWith\(\s*[\"']/[\"']\s*\)|startsWith\(\s*[\"']//|new URL\([^)]*\)\.origin|allow|whitelist|safe|isSafe|sanitiz|validate", window, re.I):
                out.append(F("medium", "Access control", "Possible open redirect via '%s' parameter" % m.group(1), f,
                             line_of(t, m.start()), snippet(t, m.start()),
                             "An attacker can craft a login link that sends the user to a malicious site after sign-in.",
                             "Accept only relative paths that start with a single `/` (reject `//` and absolute URLs) or compare against an allow-list.",
                             "low", "CWE-601", "A01"))
    return out


def hardening(files, endpoints):
    """Absence-of-control checks over the whole code base."""
    out = []
    blob = {f: t for f, t in files if not is_test(f)}
    allt = "\n".join(blob.values())
    has_auth_eps = any(re.search(r"(login|signin|sign-in|token)", e["path"], re.I) and e["method"] in ("POST", "ANY") for e in endpoints)
    has_reg = any(re.search(r"(register|signup|sign-up)", e["path"], re.I) for e in endpoints)
    if has_auth_eps and not re.search(r"(slowapi|express-rate-limit|rate.?limit|ratelimit|throttl|Throttler|rack.?attack|bucket4j|"
                                      r"flask_limiter|RateLimiter|fail2ban|lockout|too_many_requests|429)", allt, re.I):
        out.append(F("medium", "Authentication", "No rate limiting / lockout found for login endpoints", "(repository)", 0,
                     "no rate-limit library or 429 handling detected",
                     "Without throttling, passwords can be brute-forced and credential-stuffing is cheap.",
                     "Throttle login, registration, password-reset and verification endpoints per IP and per account; add temporary lockout.",
                     "medium", "CWE-307", "A07"))
    if (has_auth_eps or has_reg) and not re.search(r"(bcrypt|argon2|scrypt|pbkdf2|passlib|PasswordHasher|BCryptPasswordEncoder|"
                                                   r"password_hash|Rfc2898|make_password|werkzeug\.security|Identity|devise|has_secure_password)", allt, re.I):
        out.append(F("high", "Authentication", "No evidence of strong password hashing", "(repository)", 0,
                     "no bcrypt/argon2/scrypt/PBKDF2 usage detected",
                     "Passwords must be stored with a slow, salted hash; anything else is trivially cracked after a leak.",
                     "Use argon2id or bcrypt through the framework's password hasher.", "low", "CWE-916", "A02"))
    if endpoints and not re.search(r"(helmet|secure_?headers|SecurityHeaders|X-Frame-Options|Content-Security-Policy|"
                                   r"Strict-Transport-Security|SecurityMiddleware|add_header|X-Content-Type-Options|"
                                   r"UseHsts|headers\(\)\s*\{|Talisman|csp)", allt + "".join(t for f, t in files if f.endswith(("next.config.ts", "next.config.js", "next.config.mjs", "nginx.conf", "vercel.json", "_headers"))), re.I):
        out.append(F("medium", "Hardening", "No security headers configured", "(repository)", 0,
                     "no CSP / HSTS / X-Frame-Options / X-Content-Type-Options settings found",
                     "Security headers reduce clickjacking, MIME sniffing and XSS impact.",
                     "Add helmet / SecurityMiddleware / response headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.",
                     "medium", "CWE-693", "A05"))
    for f, t in files:
        base = f.rsplit("/", 1)[-1]
        if base == "Dockerfile" or base.startswith("Dockerfile."):
            if not re.search(r"^\s*USER\s+(?!root)", t, re.M):
                out.append(F("low", "Hardening", "Container runs as root", f, 1, "no non-root USER instruction",
                             "A compromised process has root inside the container.", "Add a non-root `USER` after installing dependencies.", "medium", "CWE-250", "A05"))
            for m in re.finditer(r"^FROM\s+\S+:latest\b", t, re.M):
                out.append(F("info", "Hardening", "Base image uses :latest", f, line_of(t, m.start()), snippet(t, m.start()),
                             "Unpinned images make builds non-reproducible and can pull vulnerable versions.", "Pin a version or digest.", "high", "CWE-1104", "A06"))
        if base in ("docker-compose.yml", "docker-compose.yaml", "compose.yml"):
            for m in re.finditer(r"^\s*-\s*[\"']?(?:0\.0\.0\.0:)?(5432|3306|27017|6379|9200|1433):\1", t, re.M):
                out.append(F("medium", "Configuration", "Database/cache port published on all interfaces", f, line_of(t, m.start()), snippet(t, m.start()),
                             "Data stores reachable from the network are a common breach path.", "Bind to 127.0.0.1 or remove the published port.", "medium", "CWE-668", "A05"))
    gi = next((t for f, t in files if f == ".gitignore"), None)
    if gi is not None and not re.search(r"^\.?env", gi, re.M | re.I):
        out.append(F("low", "Secrets", ".gitignore does not exclude .env files", ".gitignore", 1, "no .env entry",
                     "Real environment files could be committed by accident.", "Add `.env` and `.env.*` (keep `.env.example`).", "high", "CWE-540", "A05"))
    return out


def run(files, endpoints):
    files = list(files)
    out = scan_lines(files) + env_files(files, None) + cookies(files) + open_redirect(files) + hardening(files, endpoints)
    seen, res = set(), []
    for x in out:
        k = (x["title"], x["file"], x["line"])
        if k not in seen:
            seen.add(k)
            res.append(x)
    return res

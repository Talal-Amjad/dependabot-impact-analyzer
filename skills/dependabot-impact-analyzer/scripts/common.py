#!/usr/bin/env python3
"""Shared helpers: version parsing/comparison, range matching, file walking, JSON I/O.

Standard library only (Python 3.10+).
"""
import json
import os
import re
import sys

SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "env", "__pycache__", "dist", "build",
    ".next", ".nuxt", ".expo", "coverage", "target", "vendor", ".gradle", ".idea",
    ".vscode", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".turbo", "out",
    ".dependabot-impact", "site-packages", "Pods", "bin", "obj",
}

_PRE_RANK = {"dev": -4, "a": -3, "alpha": -3, "b": -2, "beta": -2, "c": -1, "rc": -1,
             "pre": -1, "preview": -1}


def log(msg):
    sys.stderr.write(str(msg) + "\n")


def read_text(path, limit=2_000_000):
    try:
        if os.path.getsize(path) > limit:
            return ""
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def dump_json(obj, path):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False, sort_keys=False)


def walk(root, skip_dirs=SKIP_DIRS):
    """Yield (dirpath, filenames) while skipping heavy/generated directories."""
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in skip_dirs)  # sorted -> deterministic output
        yield dp, sorted(fns)


def rel(path, root):
    return os.path.relpath(path, root).replace(os.sep, "/")


# --------------------------------------------------------------------------- versions
def norm_pkg(name, ecosystem=""):
    n = name.strip()
    if ecosystem in ("pypi", "pip"):
        return re.sub(r"[-_.]+", "-", n).lower()
    return n.lower() if ecosystem in ("rubygems", "composer", "maven") else n


def vkey(v):
    """Comparable key for semver / PEP 440 style versions (lenient)."""
    v = str(v).strip().lstrip("vV=")
    v = v.split("+")[0]
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return ((0,), (0, 0), 0, 0)
    release = [int(x) for x in m.group(1).split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    rest = m.group(2).lower().lstrip("-._")
    pre = (0, 0)  # (0, 0) == final release
    post = 0
    dev = 0
    pm = re.match(r"^(alpha|beta|preview|pre|rc|a|b|c)[-._]?(\d*)", rest)
    if pm:
        pre = (_PRE_RANK[pm.group(1)], int(pm.group(2) or 0))
        rest = rest[pm.end():].lstrip("-._")
    elif rest and not re.match(r"^(post|rev|r|dev)", rest):
        # semver prerelease tag such as "-next.1" / "-canary"
        pre = (-3, 0)
        rest = ""
    pm = re.match(r"^(post|rev|r)[-._]?(\d*)", rest)
    if pm:
        post = int(pm.group(2) or 0) + 1
        rest = rest[pm.end():].lstrip("-._")
    pm = re.match(r"^dev[-._]?(\d*)", rest)
    if pm:
        dev = -1
    return (tuple(release), pre, post, dev)


def _pad(a, b):
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


def cmp_versions(a, b):
    ka, kb = vkey(a), vkey(b)
    ra, rb = _pad(ka[0], kb[0])
    if ra != rb:
        return -1 if ra < rb else 1
    for x, y in zip(ka[1:], kb[1:]):
        if x != y:
            return -1 if x < y else 1
    return 0


def max_version(versions):
    best = None
    for v in versions:
        if v and (best is None or cmp_versions(v, best) > 0):
            best = v
    return best


def release_tuple(v):
    t = list(vkey(v)[0])
    while len(t) < 3:
        t.append(0)
    return t


def bump_type(old, new):
    """Return 'major' | 'minor' | 'patch' | 'none' | 'downgrade' for old -> new.

    For 0.x versions a minor bump is treated as 'major' (semver says anything may change).
    """
    if not old or not new:
        return "unknown"
    c = cmp_versions(old, new)
    if c == 0:
        return "none"
    if c > 0:
        return "downgrade"
    o, n = release_tuple(old), release_tuple(new)
    if n[0] != o[0]:
        return "major"
    if o[0] == 0:
        return "major" if n[1] != o[1] else "minor"
    if n[1] != o[1]:
        return "minor"
    return "patch"


_CMP_RE = re.compile(r"^\s*(>=|<=|===|==|!=|~=|>|<|=)?\s*v?([0-9][^\s,]*)\s*$")


def in_ghsa_range(version, rng):
    """GHSA style range: '>= 1.0.0, < 1.2.3' (comma separated, all must hold)."""
    if not rng:
        return True
    for part in str(rng).split(","):
        part = part.strip()
        if not part:
            continue
        m = _CMP_RE.match(part)
        if not m:
            return True  # unknown syntax: be conservative and treat as affected
        op, ver = m.group(1) or "=", m.group(2)
        c = cmp_versions(version, ver)
        ok = {"=": c == 0, "==": c == 0, "===": c == 0, "!=": c != 0, ">": c > 0,
              ">=": c >= 0, "<": c < 0, "<=": c <= 0, "~=": c >= 0}[op]
        if not ok:
            return False
    return True


# ------------------------------------------------------------------ npm range matching
def _x_parts(s):
    s = s.strip().lstrip("vV=")
    parts = s.split("-", 1)[0].split(".")
    nums = []
    for p in parts[:3]:
        if p in ("x", "X", "*", ""):
            break
        try:
            nums.append(int(re.match(r"\d+", p).group(0)))
        except (AttributeError, ValueError):
            break
    return nums


def _expand_npm_comparator(tok):
    """Return list of (op, version) tuples for one npm comparator token."""
    tok = tok.strip()
    if tok in ("", "*", "x", "X", "latest"):
        return []
    m = re.match(r"^(\^|~>?|>=|<=|>|<|=)?\s*(.+)$", tok)
    op, rest = m.group(1) or "", m.group(2)
    nums = _x_parts(rest)
    if not nums:
        return []
    full = nums + [0] * (3 - len(nums))
    lo = ".".join(map(str, full))
    if op == "^":
        if nums[0] > 0 or len(nums) == 1:
            hi = [nums[0] + 1, 0, 0]
        elif len(nums) == 2 or nums[1] > 0:
            hi = [0, (nums[1] if len(nums) > 1 else 0) + 1, 0]
        else:
            hi = [0, 0, (nums[2] if len(nums) > 2 else 0) + 1]
        return [(">=", lo), ("<", ".".join(map(str, hi)))]
    if op in ("~", "~>"):
        hi = [nums[0], nums[1] + 1, 0] if len(nums) >= 2 else [nums[0] + 1, 0, 0]
        return [(">=", lo), ("<", ".".join(map(str, hi)))]
    if op in ("", "=") and len(nums) < 3:
        hi = [nums[0], nums[1] + 1, 0] if len(nums) == 2 else [nums[0] + 1, 0, 0]
        return [(">=", lo), ("<", ".".join(map(str, hi)))]
    if op == ">" and len(nums) < 3:
        hi = [nums[0], nums[1] + 1, 0] if len(nums) == 2 else [nums[0] + 1, 0, 0]
        return [(">=", ".".join(map(str, hi)))]
    if op == "<=" and len(nums) < 3:
        hi = [nums[0], nums[1] + 1, 0] if len(nums) == 2 else [nums[0] + 1, 0, 0]
        return [("<", ".".join(map(str, hi)))]
    return [(op or "=", lo if len(nums) < 3 else rest.strip().lstrip("vV="))]


def npm_satisfies(version, rng):
    """Small npm semver range matcher. Unknown syntax returns True (do not block)."""
    if rng is None:
        return True
    rng = str(rng).strip()
    if rng.startswith(("npm:", "git", "http", "file:", "link:", "workspace:")) or "/" in rng \
            and not re.match(r"^[\^~<>=0-9vx*]", rng):
        return True
    for alt in rng.split("||"):
        alt = alt.strip()
        alt = re.sub(r"\s+-\s+", " - ", alt)
        hy = re.match(r"^(\S+) - (\S+)$", alt)
        if hy:
            conds = [(">=", hy.group(1).lstrip("vV"))]
            hi = _x_parts(hy.group(2))
            if len(hi) < 3 and hi:
                bumped = hi[:-1] + [hi[-1] + 1]
                conds.append(("<", ".".join(map(str, bumped + [0] * (3 - len(bumped))))))
            else:
                conds.append(("<=", hy.group(2).lstrip("vV")))
        else:
            alt = re.sub(r"(>=|<=|>|<|=|\^|~>?)\s+", r"\1", alt)
            conds = []
            for tok in alt.split():
                conds.extend(_expand_npm_comparator(tok))
        if all(_check(version, op, v) for op, v in conds):
            return True
    return False


def _check(version, op, ver):
    c = cmp_versions(version, ver)
    return {"=": c == 0, ">": c > 0, ">=": c >= 0, "<": c < 0, "<=": c <= 0}.get(op, True)


def npm_min_version(rng):
    """Lowest version admitted by an npm range (best effort), or None."""
    if not rng:
        return None
    best = None
    for alt in str(rng).split("||"):
        nums = _x_parts(re.sub(r"^[\^~>=<\s]+", "", alt.strip().split()[0] if alt.strip() else ""))
        if nums:
            v = ".".join(map(str, nums + [0] * (3 - len(nums))))
            if best is None or cmp_versions(v, best) < 0:
                best = v
    return best


# ------------------------------------------------------------ PEP 440 specifier matching
def pep440_satisfies(version, spec):
    """Basic PEP 440 specifier matching ('>=3.9,<4', '~=1.4', '==2.*'). Unknown -> True."""
    if not spec:
        return True
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"^(===|==|!=|~=|>=|<=|>|<)\s*([0-9][^\s;]*)$", part)
        if not m:
            return True
        op, ver = m.groups()
        if op in ("==", "!=") and ver.endswith(".*"):
            base = ver[:-2]
            n = len(base.split("."))
            same = release_tuple(version)[:n] == release_tuple(base)[:n]
            if (op == "==") != same:
                return False
            continue
        if op == "~=":
            rt = list(vkey(ver)[0])
            hi = rt[:-1] if len(rt) > 1 else rt
            hi = hi[:-1] + [hi[-1] + 1]
            if not (cmp_versions(version, ver) >= 0 and cmp_versions(
                    version, ".".join(map(str, hi))) < 0):
                return False
            continue
        if not _check(version, "=" if op in ("==", "===") else op, ver) and op != "!=":
            return False
        if op == "!=" and cmp_versions(version, ver) == 0:
            return False
    return True


def pep440_min_version(spec):
    """Lower bound from a specifier, e.g. '>=3.13,<3.15' -> '3.13'."""
    if not spec:
        return None
    for part in str(spec).split(","):
        m = re.match(r"^\s*(>=|==|~=|>)\s*([0-9][0-9.]*)", part)
        if m:
            return m.group(2)
    return None


SEVERITIES = ["low", "medium", "high", "critical"]


def sev_index(s):
    s = (s or "").lower()
    if s == "moderate":
        s = "medium"
    return SEVERITIES.index(s) if s in SEVERITIES else 1


def sev_name(i):
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, i))]

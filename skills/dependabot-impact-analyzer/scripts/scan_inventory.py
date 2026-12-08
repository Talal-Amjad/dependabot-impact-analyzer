#!/usr/bin/env python3
"""Stage 1 - inventory every dependency manifest/lockfile in a repository.

Usage: scan_inventory.py <repo> [--out inventory.json]

Output JSON: {repo, components: [{id, dir, ecosystem, manifest, lockfile, packages: [...]}],
              infra: {docker: [...], actions: [...]}, dependabot_config: {...}}
Each package: {name, version, direct, dev, specifier, requires: {name: range}, dependents: [names],
               path: [direct-root, ..., name]}
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (dump_json, load_json, log, norm_pkg, read_text, rel, walk)  # noqa: E402

try:  # Python 3.11+
    import tomllib  # type: ignore
except ImportError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None


# ---------------------------------------------------------------------------- npm
def _lock_resolve(packages, from_key, dep):
    """Resolve `dep` as Node would: nested node_modules first, then walk up."""
    base = from_key
    while True:
        cand = (base + "/node_modules/" + dep) if base else ("node_modules/" + dep)
        if cand in packages:
            return cand
        if not base:
            return None
        idx = base.rfind("/node_modules/")
        base = base[:idx] if idx != -1 else ""


def parse_npm(dirpath, root):
    pj = load_json(os.path.join(dirpath, "package.json"), {}) or {}
    lock = load_json(os.path.join(dirpath, "package-lock.json")) or \
        load_json(os.path.join(dirpath, "npm-shrinkwrap.json"))
    lockname = "package-lock.json" if os.path.exists(os.path.join(dirpath, "package-lock.json")) \
        else ("npm-shrinkwrap.json" if lock else None)
    direct = {}
    for sect, dev in (("dependencies", False), ("optionalDependencies", False),
                      ("peerDependencies", False), ("devDependencies", True)):
        for n, r in (pj.get(sect) or {}).items():
            direct.setdefault(n, {"specifier": r, "dev": dev, "section": sect})
    comp = {"ecosystem": "npm", "manifest": "package.json", "lockfile": lockname,
            "name": pj.get("name") or os.path.basename(dirpath), "engines": pj.get("engines") or {},
            "scripts": pj.get("scripts") or {}, "packages": [], "notes": []}
    if not lock:
        comp["notes"].append("No package-lock.json: versions below are declared ranges, not what is installed.")
        from common import npm_min_version
        for n, d in direct.items():
            comp["packages"].append({"name": n, "version": npm_min_version(d["specifier"]) or "0.0.0",
                                     "direct": True, "dev": d["dev"], "specifier": d["specifier"],
                                     "requires": {}, "dependents": [], "path": [n], "approximate": True})
        return comp
    pk = lock.get("packages")
    if pk is None:  # lockfile v1
        pk = {}

        def flat(deps, prefix):
            for n, info in (deps or {}).items():
                key = (prefix + "/node_modules/" + n) if prefix else "node_modules/" + n
                pk[key] = {"version": info.get("version"), "dev": info.get("dev", False),
                           "dependencies": info.get("requires", {})}
                flat(info.get("dependencies"), key)
        flat(lock.get("dependencies"), "")
        pk[""] = {"dependencies": pj.get("dependencies", {}), "devDependencies": pj.get("devDependencies", {})}
    # Build graph
    edges = {}
    for key, info in pk.items():
        if key == "" or info.get("link"):
            pass
        deps = {}
        for sect in ("dependencies", "optionalDependencies", "peerDependencies"):
            deps.update(info.get(sect) or {})
        if key == "":
            deps.update(info.get("devDependencies") or {})
        out = []
        for dn in deps:
            t = _lock_resolve(pk, key, dn)
            if t:
                out.append((dn, t))
        edges[key] = out
    # BFS from root (shortest path from a direct dependency)
    parent = {"": None}
    order = [""]
    for k in order:
        for _, t in edges.get(k, []):
            if t not in parent:
                parent[t] = k
                order.append(t)
    dependents = {}
    for k, outs in edges.items():
        for dn, t in outs:
            nm = pk[k].get("name") or _name_from_key(k) if k else None
            if nm:
                dependents.setdefault(t, set()).add(nm)
    for key, info in pk.items():
        if key == "" or not info.get("version"):
            continue
        name = info.get("name") or _name_from_key(key)
        chain = []
        cur = key
        while cur:
            chain.append(pk[cur].get("name") or _name_from_key(cur))
            cur = parent.get(cur)
        chain.reverse()
        d = direct.get(name)
        reqs = {}
        for sect in ("dependencies", "optionalDependencies"):
            reqs.update(info.get(sect) or {})
        comp["packages"].append({
            "name": name, "version": info["version"], "direct": bool(d) and "node_modules/" + name == key,
            "dev": bool(info.get("dev")) or (bool(d) and d["dev"] and "node_modules/" + name == key),
            "specifier": d["specifier"] if d else None, "requires": reqs,
            "dependents": sorted(dependents.get(key, [])), "path": chain if chain else [name],
            "optional": bool(info.get("optional")), "peer": bool(info.get("peer")),
        })
    return comp


def _name_from_key(key):
    i = key.rfind("node_modules/")
    return key[i + len("node_modules/"):] if i != -1 else key


# -------------------------------------------------------------------------- python
def _toml_blocks(text):
    """Minimal fallback parser: split [[package]] blocks, extract name/version/deps."""
    pkgs = []
    for blk in re.split(r"^\[\[package\]\]\s*$", text, flags=re.M)[1:]:
        head = re.split(r"^\[", blk, maxsplit=1, flags=re.M)[0]
        name = re.search(r'^name\s*=\s*"([^"]+)"', head, re.M)
        ver = re.search(r'^version\s*=\s*"([^"]+)"', head, re.M)
        src = re.search(r"^source\s*=\s*(\{[^\n]*\}|\"[^\"]*\")", head, re.M)
        deps = []
        dm = re.search(r"^dependencies\s*=\s*\[(.*?)^\]", head, re.M | re.S)
        if dm:
            deps = re.findall(r'name\s*=\s*"([^"]+)"', dm.group(1))
        dev_deps, groups = [], {}
        for g in re.finditer(r"^\[package\.dev-dependencies\]\s*\n(.*?)(?=^\[|\Z)", blk, re.M | re.S):
            for gm in re.finditer(r"^([\w-]+)\s*=\s*\[(.*?)^\]", g.group(1), re.M | re.S):
                names = re.findall(r'name\s*=\s*"([^"]+)"', gm.group(2))
                groups[gm.group(1)] = names
                dev_deps += names
        if name and ver:
            pkgs.append({"name": name.group(1), "version": ver.group(1), "dependencies": deps,
                         "dev_dependencies": dev_deps, "source": src.group(1) if src else ""})
    return pkgs


def _lock_packages(path):
    text = read_text(path, limit=20_000_000)
    if tomllib:
        try:
            data = tomllib.loads(text)
            out = []
            for p in data.get("package", []):
                deps = [d["name"] if isinstance(d, dict) else str(d) for d in p.get("dependencies", [])]
                if isinstance(p.get("dependencies"), dict):  # poetry
                    deps = list(p["dependencies"].keys())
                dd = []
                for g in (p.get("dev-dependencies") or {}).values():
                    dd += [d["name"] for d in g]
                out.append({"name": p["name"], "version": p.get("version", ""), "dependencies": deps,
                            "dev_dependencies": dd, "source": json.dumps(p.get("source", ""))})
            return out
        except Exception as exc:  # noqa: BLE001
            log("tomllib failed on %s (%s); using fallback parser" % (path, exc))
    return _toml_blocks(text)


def _pyproject_info(path):
    text = read_text(path)
    info = {"deps": {}, "dev": {}, "requires_python": None, "name": None}
    data = None
    if tomllib and text:
        try:
            data = tomllib.loads(text)
        except Exception:  # noqa: BLE001
            data = None
    if data is not None:
        proj = data.get("project", {})
        info["name"] = proj.get("name")
        info["requires_python"] = proj.get("requires-python")
        arrays = [(proj.get("dependencies", []), False)]
        for g in (data.get("dependency-groups") or {}).values():
            arrays.append(([x for x in g if isinstance(x, str)], True))
        for g in (proj.get("optional-dependencies") or {}).values():
            arrays.append((g, False))
        for arr, dev in arrays:
            for req in arr:
                n, s = _split_req(req)
                if n:
                    (info["dev"] if dev else info["deps"])[norm_pkg(n, "pypi")] = s
        poetry = (data.get("tool") or {}).get("poetry") or {}
        for n, s in (poetry.get("dependencies") or {}).items():
            if n.lower() != "python":
                info["deps"][norm_pkg(n, "pypi")] = s if isinstance(s, str) else (s or {}).get("version", "")
            else:
                info["requires_python"] = s if isinstance(s, str) else None
        for n, s in (poetry.get("dev-dependencies") or {}).items():
            info["dev"][norm_pkg(n, "pypi")] = s if isinstance(s, str) else (s or {}).get("version", "")
        return info
    # fallback regex parse
    m = re.search(r'^requires-python\s*=\s*"([^"]+)"', text, re.M)
    info["requires_python"] = m.group(1) if m else None
    m = re.search(r'^name\s*=\s*"([^"]+)"', text, re.M)
    info["name"] = m.group(1) if m else None
    dm = re.search(r"^dependencies\s*=\s*\[(.*?)^\]", text, re.M | re.S)
    for req in re.findall(r'"([^"]+)"', dm.group(1)) if dm else []:
        n, s = _split_req(req)
        if n:
            info["deps"][norm_pkg(n, "pypi")] = s
    gm = re.search(r"^\[dependency-groups\]\s*\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
    for req in re.findall(r'"([^"]+)"', gm.group(1)) if gm else []:
        n, s = _split_req(req)
        if n:
            info["dev"][norm_pkg(n, "pypi")] = s
    return info


def _split_req(req):
    m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;]*)", req)
    if not m:
        return None, ""
    return m.group(1), m.group(3).strip()


def parse_python(dirpath, root):
    files = os.listdir(dirpath)
    comp = {"ecosystem": "pypi", "manifest": None, "lockfile": None, "packages": [], "notes": [],
            "name": os.path.basename(dirpath), "requires_python": None}
    pyp = os.path.join(dirpath, "pyproject.toml")
    info = {"deps": {}, "dev": {}, "requires_python": None, "name": None}
    if os.path.exists(pyp):
        info = _pyproject_info(pyp)
        comp["manifest"] = "pyproject.toml"
        comp["name"] = info.get("name") or comp["name"]
        comp["requires_python"] = info.get("requires_python")
    lock_pkgs = None
    for lf in ("uv.lock", "poetry.lock"):
        if lf in files:
            lock_pkgs = _lock_packages(os.path.join(dirpath, lf))
            comp["lockfile"] = lf
            break
    if lock_pkgs is None and "Pipfile.lock" in files:
        pl = load_json(os.path.join(dirpath, "Pipfile.lock"), {})
        lock_pkgs = []
        for sect, dev in (("default", False), ("develop", True)):
            for n, d in (pl.get(sect) or {}).items():
                v = (d.get("version") or "").lstrip("=")
                lock_pkgs.append({"name": n, "version": v, "dependencies": [], "dev_dependencies": [],
                                  "_dev": dev, "source": ""})
        comp["lockfile"] = "Pipfile.lock"
        comp["manifest"] = comp["manifest"] or "Pipfile"
    if lock_pkgs is None:
        reqs = [f for f in files if re.match(r"^requirements.*\.txt$", f)]
        pinned = []
        for rf in reqs:
            for line in read_text(os.path.join(dirpath, rf)).splitlines():
                m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([0-9][^\s;#]*)", line)
                if m:
                    pinned.append({"name": m.group(1), "version": m.group(2), "dependencies": [],
                                   "dev_dependencies": [], "source": "", "_dev": "dev" in rf or "test" in rf})
        if pinned:
            lock_pkgs = pinned
            comp["lockfile"] = ", ".join(reqs)
            comp["manifest"] = comp["manifest"] or reqs[0]
            comp["notes"].append("requirements*.txt used as lock: only '==' pinned lines are analysed.")
    if lock_pkgs is None:
        comp["notes"].append("No lock file: cannot know installed versions; pin/lock to get exact results.")
        return comp
    byname = {norm_pkg(p["name"], "pypi"): p for p in lock_pkgs}
    root_names = [n for n, p in byname.items()
                  if "virtual" in p.get("source", "") or "editable" in p.get("source", "")
                  or norm_pkg(info.get("name") or "", "pypi") == n]
    direct_rt = dict(info["deps"])
    direct_dev = dict(info["dev"])
    for rn in root_names:
        for d in byname[rn]["dependencies"]:
            direct_rt.setdefault(norm_pkg(d, "pypi"), "")
        for d in byname[rn].get("dev_dependencies", []):
            direct_dev.setdefault(norm_pkg(d, "pypi"), "")
    for n, p in byname.items():
        if p.get("_dev") is not None and not direct_rt and not direct_dev:
            (direct_dev if p["_dev"] else direct_rt).setdefault(n, "")
    reverse = {}
    for n, p in byname.items():
        for d in p["dependencies"]:
            reverse.setdefault(norm_pkg(d, "pypi"), set()).add(n)
    # shortest path from a direct dep (BFS on forward edges)
    parent = {}
    queue = []
    for n in list(direct_rt) + [d for d in direct_dev if d not in direct_rt]:
        if n in byname:
            parent[n] = None
            queue.append(n)
    for n in queue:
        for d in byname[n]["dependencies"]:
            dn = norm_pkg(d, "pypi")
            if dn in byname and dn not in parent:
                parent[dn] = n
                queue.append(dn)
    runtime_reach = set()
    stack = [n for n in direct_rt if n in byname]
    while stack:
        n = stack.pop()
        if n in runtime_reach:
            continue
        runtime_reach.add(n)
        for d in byname[n]["dependencies"]:
            dn = norm_pkg(d, "pypi")
            if dn in byname:
                stack.append(dn)
    for n, p in byname.items():
        if n in root_names:
            continue
        chain, cur = [], n
        while cur:
            chain.append(cur)
            cur = parent.get(cur)
        chain.reverse()
        is_direct = n in direct_rt or n in direct_dev
        comp["packages"].append({
            "name": p["name"], "version": p["version"], "direct": is_direct,
            "dev": n not in runtime_reach if (direct_rt or direct_dev) else bool(p.get("_dev")),
            "specifier": direct_rt.get(n) or direct_dev.get(n) or None, "requires": {},
            "dependents": sorted(x for x in reverse.get(n, []) if x not in root_names),
            "path": chain or [n],
        })
    return comp


# ----------------------------------------------------------------- other ecosystems
def parse_go(dirpath, root):
    text = read_text(os.path.join(dirpath, "go.mod"))
    comp = {"ecosystem": "go", "manifest": "go.mod", "lockfile": "go.sum" if
            os.path.exists(os.path.join(dirpath, "go.sum")) else None, "packages": [], "notes": [],
            "name": (re.search(r"^module\s+(\S+)", text, re.M) or [None, os.path.basename(dirpath)])[1]}
    gv = re.search(r"^go\s+(\S+)", text, re.M)
    comp["go_version"] = gv.group(1) if gv else None
    for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-/~]+\.[\w.\-/~]+)\s+(v[0-9][^\s]*)(\s*//\s*indirect)?",
                         text, re.M):
        if m.group(1) in ("module", "replace", "exclude", "retract"):
            continue
        comp["packages"].append({"name": m.group(1), "version": m.group(2).lstrip("v"),
                                 "direct": not m.group(3), "dev": False, "specifier": m.group(2),
                                 "requires": {}, "dependents": [], "path": [m.group(1)]})
    return comp


def parse_cargo(dirpath, root):
    pkgs = _lock_packages(os.path.join(dirpath, "Cargo.lock"))
    toml = read_text(os.path.join(dirpath, "Cargo.toml"))
    declared = set(re.findall(r"^([A-Za-z0-9_\-]+)\s*=", toml, re.M))
    comp = {"ecosystem": "cargo", "manifest": "Cargo.toml", "lockfile": "Cargo.lock", "packages": [],
            "notes": [], "name": os.path.basename(dirpath)}
    for p in pkgs:
        comp["packages"].append({"name": p["name"], "version": p["version"], "direct": p["name"] in declared,
                                 "dev": False, "specifier": None, "requires": {}, "dependents": [],
                                 "path": [p["name"]]})
    return comp


def parse_composer(dirpath, root):
    lock = load_json(os.path.join(dirpath, "composer.lock"), {})
    cj = load_json(os.path.join(dirpath, "composer.json"), {}) or {}
    direct = set((cj.get("require") or {}).keys()) | set((cj.get("require-dev") or {}).keys())
    comp = {"ecosystem": "composer", "manifest": "composer.json", "lockfile": "composer.lock",
            "packages": [], "notes": [], "name": cj.get("name") or os.path.basename(dirpath)}
    for sect, dev in (("packages", False), ("packages-dev", True)):
        for p in lock.get(sect, []) or []:
            comp["packages"].append({"name": p["name"], "version": str(p.get("version", "")).lstrip("v"),
                                     "direct": p["name"] in direct, "dev": dev, "specifier": None,
                                     "requires": p.get("require", {}), "dependents": [], "path": [p["name"]]})
    return comp


def parse_gems(dirpath, root):
    text = read_text(os.path.join(dirpath, "Gemfile.lock"))
    gem = read_text(os.path.join(dirpath, "Gemfile"))
    direct = set(re.findall(r"^\s*gem\s+['\"]([^'\"]+)['\"]", gem, re.M))
    comp = {"ecosystem": "rubygems", "manifest": "Gemfile", "lockfile": "Gemfile.lock", "packages": [],
            "notes": [], "name": os.path.basename(dirpath)}
    for m in re.finditer(r"^    ([A-Za-z0-9_.\-]+) \(([0-9][^)\s]*)\)", text, re.M):
        comp["packages"].append({"name": m.group(1), "version": m.group(2), "direct": m.group(1) in direct,
                                 "dev": False, "specifier": None, "requires": {}, "dependents": [],
                                 "path": [m.group(1)]})
    return comp


def parse_maven(dirpath, root):
    text = read_text(os.path.join(dirpath, "pom.xml"))
    comp = {"ecosystem": "maven", "manifest": "pom.xml", "lockfile": None, "packages": [],
            "notes": ["Maven: only dependencies with a literal <version> or a <properties> version are "
                      "analysed; BOM/parent-managed versions are not resolved."],
            "name": os.path.basename(dirpath)}
    props = dict(re.findall(r"<([\w.\-]+)>([^<$]+)</\1>", text))
    for m in re.finditer(r"<dependency>(.*?)</dependency>", text, re.S):
        blk = m.group(1)
        g = re.search(r"<groupId>([^<]+)</groupId>", blk)
        a = re.search(r"<artifactId>([^<]+)</artifactId>", blk)
        v = re.search(r"<version>([^<]+)</version>", blk)
        if not (g and a and v):
            continue
        ver = v.group(1).strip()
        pm = re.match(r"^\$\{(.+)\}$", ver)
        if pm:
            ver = props.get(pm.group(1), "")
        if not ver or "$" in ver:
            continue
        scope = re.search(r"<scope>([^<]+)</scope>", blk)
        comp["packages"].append({"name": "%s:%s" % (g.group(1).strip(), a.group(1).strip()), "version": ver,
                                 "direct": True, "dev": bool(scope and scope.group(1) == "test"),
                                 "specifier": ver, "requires": {}, "dependents": [], "path": [a.group(1)]})
    return comp



def parse_js_lock_only(dirpath, root):
    """yarn.lock / pnpm-lock.yaml (flat: versions + direct/dev flags from package.json)."""
    pj = load_json(os.path.join(dirpath, "package.json"), {}) or {}
    direct = {n: False for n in (pj.get("dependencies") or {})}
    direct.update({n: True for n in (pj.get("devDependencies") or {})})
    comp = {"ecosystem": "npm", "manifest": "package.json", "lockfile": None, "packages": [], "notes": [],
            "name": pj.get("name") or os.path.basename(dirpath), "engines": pj.get("engines") or {},
            "scripts": pj.get("scripts") or {}}
    found = {}
    yl = os.path.join(dirpath, "yarn.lock")
    pl = os.path.join(dirpath, "pnpm-lock.yaml")
    if os.path.exists(yl):
        comp["lockfile"] = "yarn.lock"
        text = read_text(yl, 20_000_000)
        for m in re.finditer(r'^"?((?:@[^/@"]+/)?[^@"\s,]+)@[^\n]*:\n(?:\s+.*\n)*?\s+version:?\s+"?([^"\n]+)"?',
                             text, re.M):
            found.setdefault((m.group(1), m.group(2)), 1)
    elif os.path.exists(pl):
        comp["lockfile"] = "pnpm-lock.yaml"
        text = read_text(pl, 20_000_000)
        for m in re.finditer(r"^\s{2,4}'?/?((?:@[^/@']+/)?[^@'\s/]+)[@/](\d[^():'\s]*)[^:\n]*:\s*$", text, re.M):
            found.setdefault((m.group(1), m.group(2)), 1)
    comp["notes"].append("%s parsed flat: transitive dependency paths are not resolved." % comp["lockfile"])
    for (n, v) in sorted(found):
        comp["packages"].append({"name": n, "version": v, "direct": n in direct, "dev": direct.get(n, False),
                                 "specifier": None, "requires": {}, "dependents": [], "path": [n]})
    return comp


def parse_nuget(dirpath, root):
    comp = {"ecosystem": "nuget", "manifest": None, "lockfile": None, "packages": [], "notes": [],
            "name": os.path.basename(dirpath)}
    seen = {}
    for fn in os.listdir(dirpath):
        if fn.endswith((".csproj", ".fsproj", ".vbproj", ".props")):
            comp["manifest"] = comp["manifest"] or fn
            for m in re.finditer(r'<PackageReference\s+(?:Include|Update)="([^"]+)"[^>]*?Version="([^"$]+)"',
                                 read_text(os.path.join(dirpath, fn))):
                seen[m.group(1)] = (m.group(2), True)
    lk = load_json(os.path.join(dirpath, "packages.lock.json"), {}) or {}
    for fw in (lk.get("dependencies") or {}).values():
        comp["lockfile"] = "packages.lock.json"
        for n, d in fw.items():
            seen[n] = (d.get("resolved") or d.get("version"), d.get("type") == "Direct")
    for n, (v, dr) in seen.items():
        if v:
            comp["packages"].append({"name": n, "version": v.strip("[]"), "direct": dr, "dev": False,
                                     "specifier": v, "requires": {}, "dependents": [], "path": [n]})
    return comp


def parse_pub(dirpath, root):
    text = read_text(os.path.join(dirpath, "pubspec.lock"))
    comp = {"ecosystem": "pub", "manifest": "pubspec.yaml", "lockfile": "pubspec.lock", "packages": [],
            "notes": [], "name": os.path.basename(dirpath)}
    for m in re.finditer(r'^  ([\w_]+):\n(?:    .*\n)*?    dependency: "([^"]+)"\n(?:    .*\n)*?    version: "([^"]+)"',
                         text, re.M):
        comp["packages"].append({"name": m.group(1), "version": m.group(3), "direct": "direct" in m.group(2),
                                 "dev": "dev" in m.group(2), "specifier": None, "requires": {},
                                 "dependents": [], "path": [m.group(1)]})
    return comp


def parse_gradle(dirpath, root):
    comp = {"ecosystem": "maven", "manifest": None, "lockfile": None, "packages": [], "notes": [
        "Gradle: only literal 'group:artifact:version' coordinates are analysed (no catalog/BOM resolution)."],
        "name": os.path.basename(dirpath)}
    for fn in ("build.gradle", "build.gradle.kts", "libs.versions.toml"):
        p = os.path.join(dirpath, fn)
        if os.path.exists(p):
            comp["manifest"] = comp["manifest"] or fn
            for m in re.finditer(r"""['"]([\w.\-]+):([\w.\-]+):([0-9][\w.\-]*)['"]""", read_text(p)):
                comp["packages"].append({"name": "%s:%s" % (m.group(1), m.group(2)), "version": m.group(3),
                                         "direct": True, "dev": False, "specifier": m.group(3), "requires": {},
                                         "dependents": [], "path": [m.group(2)]})
    return comp


def parse_swift(dirpath, root):
    d = load_json(os.path.join(dirpath, "Package.resolved"), {}) or {}
    pins = d.get("pins") or (d.get("object") or {}).get("pins") or []
    comp = {"ecosystem": "swift", "manifest": "Package.swift", "lockfile": "Package.resolved", "packages": [],
            "notes": [], "name": os.path.basename(dirpath)}
    for p in pins:
        loc = p.get("location") or p.get("repositoryURL") or ""
        v = (p.get("state") or {}).get("version")
        if v:
            name = re.sub(r"\.git$", "", re.sub(r"^https?://", "", loc))
            comp["packages"].append({"name": name, "version": v, "direct": True, "dev": False,
                                     "specifier": v, "requires": {}, "dependents": [], "path": [name]})
    return comp

# ------------------------------------------------------------------------ infra
def scan_infra(root):
    infra = {"docker": [], "actions": []}
    for dp, fns in walk(root):
        for fn in fns:
            p = os.path.join(dp, fn)
            if fn == "Dockerfile" or fn.startswith("Dockerfile.") or fn.endswith(".dockerfile"):
                for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", read_text(p), re.M | re.I):
                    infra["docker"].append({"file": rel(p, root), "image": m.group(1)})
            elif fn.endswith((".yml", ".yaml")) and "/.github/workflows" in "/" + rel(dp, root):
                for m in re.finditer(r"uses:\s*([\w.\-]+/[\w.\-/]+)@(\S+)", read_text(p)):
                    infra["actions"].append({"file": rel(p, root), "action": m.group(1), "ref": m.group(2)})
    return infra


def read_dependabot_config(root):
    p = os.path.join(root, ".github", "dependabot.yml")
    if not os.path.exists(p):
        p = os.path.join(root, ".github", "dependabot.yaml")
    if not os.path.exists(p):
        return None
    text = read_text(p)
    ups = []
    for blk in re.split(r"^\s*-\s+package-ecosystem:", text, flags=re.M)[1:]:
        eco = blk.split("\n", 1)[0].strip().strip("\"'")
        dirs = re.findall(r"^\s*directory:\s*(\S+)", blk, re.M)
        dm = re.search(r"directories:\s*\[([^\]]*)\]", blk)
        if dm:
            dirs += [x.strip() for x in dm.group(1).split(",")]
        ups.append({"ecosystem": eco, "directories": dirs})
    return {"file": rel(p, root), "updates": ups}


# ------------------------------------------------------------------------- main
def inventory(root, name=None):
    root = os.path.abspath(root)
    comps = []
    for dp, fns in walk(root):
        fs = set(fns)
        found = []
        if "package.json" in fs:
            pj = load_json(os.path.join(dp, "package.json"), {}) or {}
            if pj.get("dependencies") or pj.get("devDependencies") or "package-lock.json" in fs:
                found.append(parse_npm)
        if fs & {"pyproject.toml", "uv.lock", "poetry.lock", "Pipfile.lock"} or \
                any(re.match(r"^requirements.*\.txt$", f) for f in fs):
            found.append(parse_python)
        if "go.mod" in fs:
            found.append(parse_go)
        if "Cargo.lock" in fs:
            found.append(parse_cargo)
        if "composer.lock" in fs:
            found.append(parse_composer)
        if "Gemfile.lock" in fs:
            found.append(parse_gems)
        if "pom.xml" in fs:
            found.append(parse_maven)
        if fs & {"build.gradle", "build.gradle.kts"}:
            found.append(parse_gradle)
        if "pubspec.lock" in fs:
            found.append(parse_pub)
        if "Package.resolved" in fs:
            found.append(parse_swift)
        if any(f.endswith((".csproj", ".fsproj", ".vbproj")) for f in fs) or "packages.lock.json" in fs:
            found.append(parse_nuget)
        if fs & {"yarn.lock", "pnpm-lock.yaml"} and "package-lock.json" not in fs:
            found = [f for f in found if f is not parse_npm] + [parse_js_lock_only]
        for fn in found:
            try:
                c = fn(dp, root)
            except Exception as exc:  # noqa: BLE001
                log("WARN: could not parse %s in %s: %s" % (fn.__name__, dp, exc))
                continue
            if not c["packages"] and not c["notes"]:
                continue
            c["dir"] = rel(dp, root) if dp != root else "."
            c["id"] = "%s@%s" % (c["ecosystem"], c["dir"])
            comps.append(c)
    comps.sort(key=lambda c: (c["dir"], c["ecosystem"]))
    return {"repo": root, "repo_name": name or os.path.basename(root), "components": comps,
            "infra": scan_infra(root), "dependabot_config": read_dependabot_config(root)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo")
    ap.add_argument("--out", default="inventory.json")
    ap.add_argument("--name", help="repository display name (default: folder name)")
    ap.add_argument("--source-meta", help="JSON file describing the analysed snapshot (branch, commit, ...)")
    a = ap.parse_args()
    if not os.path.isdir(a.repo):
        sys.exit("error: %s is not a directory" % a.repo)
    inv = inventory(a.repo, a.name)
    if a.source_meta:
        inv["source"] = load_json(a.source_meta)
    dump_json(inv, a.out)
    for c in inv["components"]:
        direct = sum(1 for p in c["packages"] if p["direct"])
        log("  %-28s %-9s %4d packages (%d direct)  lock=%s" % (
            c["dir"], c["ecosystem"], len(c["packages"]), direct, c.get("lockfile")))
    log("inventory written to %s" % a.out)


if __name__ == "__main__":
    main()

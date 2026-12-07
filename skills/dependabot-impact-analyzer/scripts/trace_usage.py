#!/usr/bin/env python3
"""Stage 3 - trace where each vulnerable package is used in the code base.

For every (component, vulnerable package) this finds:
  * source files that import/use it (or the direct dependency that pulls it in transitively)
  * the module (directory) each file belongs to
  * config/script/Dockerfile/CI references
  * the test files that exercise those files (directly, via imports, or by name affinity)
  * the blast radius (localized / broad / app-wide) and the commands to run the tests

Usage: trace_usage.py inventory.json advisories.json --out usage.json [--module-depth 4]
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import dump_json, load_json, log, norm_pkg, read_text, rel, walk  # noqa: E402

SRC_EXT = {
    "npm": {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".css", ".scss"},
    "pypi": {".py"}, "go": {".go"}, "cargo": {".rs"}, "composer": {".php"}, "rubygems": {".rb"},
    "maven": {".java", ".kt", ".scala"}, "nuget": {".cs", ".fs", ".vb"}, "pub": {".dart"},
    "swift": {".swift"},
}
PY_ALIASES = {
    "pyyaml": "yaml", "pillow": "PIL", "python-dateutil": "dateutil", "beautifulsoup4": "bs4",
    "scikit-learn": "sklearn", "opencv-python": "cv2", "psycopg-binary": "psycopg", "pyjwt": "jwt",
    "python-jose": "jose", "python-multipart": "multipart", "attrs": "attr", "msgpack-python": "msgpack",
    "protobuf": "google.protobuf", "python-dotenv": "dotenv", "typing-extensions": "typing_extensions",
    "uvicorn": "uvicorn", "httpx2": "httpx", "sentry-sdk": "sentry_sdk", "argon2-cffi": "argon2",
    "email-validator": "email_validator", "pydantic-settings": "pydantic_settings",
}
GENERIC_EXT = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".cs", ".php", ".rb",
               ".dart", ".swift", ".scala", ".c", ".cpp", ".h", ".ex", ".exs", ".clj"}
IMPLICIT_JSX = {"react", "react-dom"}
FRAMEWORKS = {"next", "react", "react-dom", "vue", "svelte", "express", "fastapi", "django", "flask",
              "starlette", "spring-boot", "rails", "laravel", "sqlalchemy", "pydantic", "gin", "echo"}
CONFIG_NAMES = re.compile(r"(^Dockerfile|^docker-compose.*\.ya?ml$|^Makefile$|\.sh$|^Procfile$|"
                          r"\.config\.[cm]?[jt]s$|^\.eslintrc|^babel\.config|^postcss|^tsconfig.*\.json$|"
                          r"^alembic\.ini$)")


def is_test(path):
    p = "/" + path.lower()
    b = os.path.basename(p)
    return bool(re.search(r"/(tests?|__tests__|spec|e2e|cypress)/", p) or
                re.search(r"\.(test|spec)\.[a-z]+$", b) or re.match(r"^test_.*\.py$", b) or
                b.endswith(("_test.py", "_test.go", "_spec.rb", "test.java", "tests.py")) or b == "conftest.py")


def module_of(path_in_comp, depth):
    parts = path_in_comp.split("/")[:-1]
    had_src = bool(parts) and parts[0] == "src"
    if had_src:
        parts = parts[1:]
    parts = parts[:depth]
    if parts:
        return "/".join(parts)
    return "src (top-level files)" if had_src else "(project root files)"


def py_dotted(path_in_comp):
    p = re.sub(r"\.py$", "", path_in_comp)
    p = re.sub(r"/__init__$", "", p)
    if p.startswith("src/"):
        p = p[4:]
    return p.replace("/", ".")


def collect_files(comp_dir, root, other_dirs, exts):
    files = {}
    for dp, fns in walk(comp_dir):
        reldp = rel(dp, root)
        if any(reldp == od or reldp.startswith(od + "/") for od in other_dirs):
            continue
        for fn in fns:
            ext = os.path.splitext(fn)[1].lower()
            if ext in exts:
                p = os.path.join(dp, fn)
                files[rel(p, comp_dir)] = read_text(p, limit=1_000_000)
    return files


def collect_config(comp_dir, root):
    out = {}
    cands = []
    for fn in os.listdir(comp_dir):
        if CONFIG_NAMES.search(fn) and os.path.isfile(os.path.join(comp_dir, fn)):
            cands.append(os.path.join(comp_dir, fn))
    for d in (comp_dir, root):
        wf = os.path.join(d, ".github", "workflows")
        if os.path.isdir(wf):
            cands += [os.path.join(wf, f) for f in os.listdir(wf)]
    for p in cands:
        out[rel(p, root)] = read_text(p, limit=300_000)
    return out


def bins_for(comp_dir, pkg):
    pj = os.path.join(comp_dir, "node_modules", pkg, "package.json")
    from common import load_json as lj
    d = lj(pj, {}) or {}
    b = d.get("bin")
    names = set()
    if isinstance(b, dict):
        names.update(b.keys())
    elif isinstance(b, str):
        names.add(pkg.split("/")[-1])
    return names


def roots_of(comp, pkg):
    """Direct dependencies that (transitively) pull `pkg` in."""
    by = {norm_pkg(p["name"], comp["ecosystem"]): p for p in comp["packages"]}
    start = pkg if pkg.get("dependents") is not None and pkg in comp["packages"] else None
    if not start or start["direct"]:
        return []
    seen, stack, roots = set(), [start], []
    while stack:
        cur = stack.pop()
        for d in cur.get("dependents", []):
            k = norm_pkg(d, comp["ecosystem"])
            if k in seen or k not in by:
                continue
            seen.add(k)
            if by[k]["direct"]:
                roots.append(by[k]["name"])
            else:
                stack.append(by[k])
    return sorted(set(roots))


def patterns(eco, name):
    """Return a list of compiled line regexes that indicate use of `name`."""
    esc = re.escape(name)
    if eco == "npm":
        return [re.compile(r"""(?:import|require|from|export|vi\.mock|jest\.mock|@import|@plugin|@source)"""
                           r""".*['"]%s(?:/[^'"]*)?['"]""" % esc)]
    if eco == "pypi":
        mod = PY_ALIASES.get(norm_pkg(name, "pypi"), norm_pkg(name, "pypi").replace("-", "_"))
        m = re.escape(mod)
        return [re.compile(r"^\s*(?:from|import)\s+%s(?:[.\s,]|$)" % m),
                re.compile(r"^\s*import\s+[\w.,\s]*\b%s\b" % m)]
    if eco == "go":
        return [re.compile(r'"%s(?:/[^"]*)?"' % esc)]
    if eco == "composer":
        ns = name.split("/")[-1]
        return [re.compile(r"\buse\s+[\w\\]*%s" % re.escape(ns), re.I)]
    if eco == "maven":
        grp, _, art = name.partition(":")
        return [re.compile(r"\b(?:import|using)\s+%s" % re.escape(grp))]
    if eco == "nuget":
        return [re.compile(r"\busing\s+%s" % esc, re.I)]
    if eco == "pub":
        return [re.compile(r"import\s+['\"]package:%s/" % esc)]
    return [re.compile(r"\b%s\b" % esc)]


def find_hits(files, pats, name, eco, via):
    hits = []
    for path, text in files.items():
        got = []
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 400:
                continue
            if any(p.search(line) for p in pats):
                got.append({"line": i, "text": line.strip()[:160]})
        if not got and eco == "npm" and name in IMPLICIT_JSX and path.endswith((".tsx", ".jsx")):
            got = [{"line": 1, "text": "(implicit JSX runtime)"}]
        if got:
            hits.append({"file": path, "hits": got[:5], "count": len(got), "via": via})
    return hits


def resolve_ts_spec(spec, test_path, comp_files_set):
    base = None
    if spec.startswith("."):
        base = os.path.normpath(os.path.join(os.path.dirname(test_path), spec)).replace(os.sep, "/")
    elif spec.startswith(("@/", "~/")):
        base = "src/" + spec[2:]
    else:
        return []
    out = []
    for ext in ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js"):
        if base + ext in comp_files_set:
            out.append(base + ext)
    return out


def related_tests(eco, test_files, src_hits):
    """Return {source_file: {'imports': [...], 'name': [...]}}."""
    res = {h["file"]: {"imports": set(), "name": set()} for h in src_hits}
    src_set = set(res)
    for tpath, ttext in test_files.items():
        tstem = re.sub(r"(^test_|_test$|\.test$|\.spec$)", "", os.path.splitext(os.path.basename(tpath))[0])
        tstem = re.sub(r"\.(test|spec)$", "", tstem)
        if eco == "pypi":
            imported = set(re.findall(r"^\s*(?:from|import)\s+([\w.]+)", ttext, re.M))
            for m in re.finditer(r"^\s*from\s+([\w.]+)\s+import\s+([\w, ]+)", ttext, re.M):
                for n in m.group(2).split(","):
                    imported.add("%s.%s" % (m.group(1), n.strip()))
            for s in src_set:
                d = py_dotted(s)
                if d in imported or any(i.startswith(d + ".") for i in imported):
                    res[s]["imports"].add(tpath)
        elif eco in ("npm",):
            specs = re.findall(r"""(?:from|import\(|require\(|mock\()\s*['"]([^'"]+)['"]""", ttext)
            for sp in specs:
                for target in resolve_ts_spec(sp, tpath, src_set):
                    res[target]["imports"].add(tpath)
        else:
            for s in src_set:
                if os.path.dirname(s) == os.path.dirname(tpath):
                    res[s]["imports"].add(tpath)
        for s in src_set:
            sstem = os.path.splitext(os.path.basename(s))[0]
            if sstem not in ("index", "__init__", "page", "layout") and len(sstem) > 2 and sstem == tstem:
                res[s]["name"].add(tpath)
            elif sstem in ("page", "layout", "index", "__init__"):
                parent = os.path.basename(os.path.dirname(s))
                if parent and len(parent) > 2 and parent == tstem:
                    res[s]["name"].add(tpath)
            else:
                if len(sstem) > 3 and (tstem.endswith("_" + sstem) or tstem.startswith(sstem + "_") or
                                       tstem.endswith("-" + sstem)):
                    res[s]["name"].add(tpath)
    return res


def test_commands(comp, comp_dir):
    cmds = []
    eco = comp["ecosystem"]
    if eco == "npm":
        sc = comp.get("scripts") or {}
        for k in ("lint", "typecheck", "type-check", "test", "build", "test:e2e", "e2e"):
            if k in sc:
                cmds.append({"purpose": k, "command": "npm test" if k == "test" else "npm run " + k,
                             "cwd": comp["dir"]})
    elif eco == "pypi":
        names = {norm_pkg(p["name"], "pypi") for p in comp["packages"]}
        pre = "uv run " if comp.get("lockfile") == "uv.lock" else (
            "poetry run " if comp.get("lockfile") == "poetry.lock" else "")
        if "ruff" in names:
            cmds.append({"purpose": "lint", "command": pre + "ruff check .", "cwd": comp["dir"]})
        if "mypy" in names:
            cmds.append({"purpose": "typecheck", "command": pre + "mypy .", "cwd": comp["dir"]})
        if "pytest" in names or os.path.isdir(os.path.join(comp_dir, "tests")):
            cmds.append({"purpose": "test", "command": pre + "pytest", "cwd": comp["dir"]})
    elif eco == "go":
        cmds += [{"purpose": "vet", "command": "go vet ./...", "cwd": comp["dir"]},
                 {"purpose": "test", "command": "go test ./...", "cwd": comp["dir"]},
                 {"purpose": "build", "command": "go build ./...", "cwd": comp["dir"]}]
    elif eco == "cargo":
        cmds += [{"purpose": "test", "command": "cargo test", "cwd": comp["dir"]}]
    elif eco == "composer":
        cmds += [{"purpose": "test", "command": "composer test || vendor/bin/phpunit", "cwd": comp["dir"]}]
    elif eco == "rubygems":
        cmds += [{"purpose": "test", "command": "bundle exec rspec || bundle exec rake test", "cwd": comp["dir"]}]
    elif eco == "maven":
        gr = os.path.exists(os.path.join(comp_dir, "build.gradle")) or os.path.exists(
            os.path.join(comp_dir, "build.gradle.kts"))
        cmds += [{"purpose": "test", "command": "./gradlew test" if gr else "mvn -B verify", "cwd": comp["dir"]}]
    elif eco == "nuget":
        cmds += [{"purpose": "test", "command": "dotnet test", "cwd": comp["dir"]}]
    elif eco == "pub":
        cmds += [{"purpose": "test", "command": "dart test || flutter test", "cwd": comp["dir"]}]
    elif eco == "swift":
        cmds += [{"purpose": "test", "command": "swift test", "cwd": comp["dir"]}]
    return cmds


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inventory")
    ap.add_argument("advisories")
    ap.add_argument("--out", default="usage.json")
    ap.add_argument("--module-depth", type=int, default=4)
    a = ap.parse_args()
    inv, adv = load_json(a.inventory), load_json(a.advisories)
    root = inv["repo"]
    comps = {c["id"]: c for c in inv["components"]}
    wanted = {}
    for r in adv["advisories"]:
        wanted.setdefault((r["component"], r["package"], r["installed"]), r)
    cache, usage = {}, {}
    for (cid, pname, pver), r in wanted.items():
        comp = comps.get(cid)
        if not comp:
            continue
        comp_dir = os.path.normpath(os.path.join(root, comp["dir"]))
        eco = comp["ecosystem"]
        if cid not in cache:
            others = [os.path.normpath(c["dir"]) for c in inv["components"]
                      if c["ecosystem"] == eco and c["dir"] not in (".", comp["dir"]) and
                      (comp["dir"] == "." or c["dir"].startswith(comp["dir"] + "/"))]
            files = collect_files(comp_dir, root, [o.replace(os.sep, "/") for o in others],
                                  SRC_EXT.get(eco) or GENERIC_EXT)
            cache[cid] = {"files": files, "config": collect_config(comp_dir, root),
                          "tests": {p: t for p, t in files.items() if is_test(p)},
                          "src": {p: t for p, t in files.items() if not is_test(p)}}
        c = cache[cid]
        pkg = next((p for p in comp["packages"] if p["name"] == pname and p["version"] == pver),
                    {"name": pname, "version": pver, "direct": True, "dependents": []})
        roots = roots_of(comp, pkg)
        names = [(pname, "direct")] if pkg.get("direct") else [(pname, "self")] + [(x, "via " + x) for x in roots]
        hits = []
        for n, via in names:
            hits += find_hits(c["files"], patterns(eco, n), n, eco, via)
        merged = {}
        for h in hits:
            m = merged.setdefault(h["file"], {"file": h["file"], "hits": [], "count": 0, "via": set()})
            m["hits"] += h["hits"]
            m["count"] += h["count"]
            m["via"].add(h["via"])
        files_out = []
        for f, m in sorted(merged.items()):
            files_out.append({"file": (comp["dir"] + "/" + f) if comp["dir"] != "." else f,
                              "path_in_component": f, "module": module_of(f, a.module_depth),
                              "is_test": is_test(f), "hits": m["hits"][:4], "count": m["count"],
                              "via": sorted(m["via"])})
        # config / script references
        cfg = []
        tokens = {n for n, _ in names}
        for n in list(tokens):
            tokens |= bins_for(comp_dir, n)
        for tok in sorted(tokens):
            rx = re.compile(r"(?<![\w@/.-])%s(?![\w-])" % re.escape(tok))
            for k, v in (comp.get("scripts") or {}).items():
                if rx.search(v):
                    cfg.append({"file": comp["dir"] + "/package.json", "line": 0,
                                "text": "script '%s': %s" % (k, v[:100]), "kind": "script"})
            for cf, text in c["config"].items():
                for i, line in enumerate(text.splitlines(), 1):
                    if len(line) < 300 and rx.search(line) and not line.lstrip().startswith("#"):
                        cfg.append({"file": cf, "line": i, "text": line.strip()[:140], "kind": "config"})
                        break
        # tests
        src_hits = [f for f in files_out if not f["is_test"]]
        rel_map = related_tests(eco, c["tests"], [{"file": f["path_in_component"]} for f in src_hits])
        direct_tests = sorted({f["file"] for f in files_out if f["is_test"]})
        by_import, by_name = set(), set()
        for v in rel_map.values():
            by_import |= v["imports"]
            by_name |= v["name"]
        pref = (comp["dir"] + "/") if comp["dir"] != "." else ""
        tests = {"direct": direct_tests, "by_import": sorted(pref + t for t in by_import),
                 "by_name": sorted(pref + t for t in (by_name - by_import))}
        modules = {}
        for f in src_hits:
            md = modules.setdefault(f["module"], {"module": f["module"], "files": [], "tests": set()})
            md["files"].append(f["file"])
            rm = rel_map.get(f["path_in_component"], {})
            for t in list(rm.get("imports", [])) + list(rm.get("name", [])):
                md["tests"].add(pref + t)
        for f in files_out:
            if f["is_test"]:
                modules.setdefault(f["module"], {"module": f["module"], "files": [], "tests": set()})["tests"].add(f["file"])
        mods = [{"module": m["module"], "files": sorted(m["files"]), "tests": sorted(m["tests"])}
                for m in modules.values()]
        mods.sort(key=lambda m: -len(m["files"]))
        total_src = len(c["src"]) or 1
        used_frac = len(src_hits) / float(total_src)
        if not files_out and not cfg:
            blast = "none-found"
        elif pname.lower() in FRAMEWORKS and (src_hits or cfg) or used_frac >= 0.4:
            blast = "app-wide"
        elif len(src_hits) >= 10 or len(mods) >= 4:
            blast = "broad"
        else:
            blast = "localized"
        usage["%s::%s@%s" % (cid, pname, pver)] = {
            "component": cid, "package": pname, "version": pver, "direct": bool(pkg.get("direct")), "roots": roots,
            "files": files_out, "modules": mods, "config_refs": cfg[:12], "tests": tests,
            "blast_radius": blast, "source_files_using": len(src_hits), "source_files_total": len(c["src"]),
            "test_files_total": len(c["tests"]), "usage_found": bool(files_out or cfg),
        }
    comp_cmds = {cid: test_commands(comps[cid], os.path.join(root, comps[cid]["dir"])) for cid in comps}
    dump_json({"usage": usage, "test_commands": comp_cmds, "module_depth": a.module_depth}, a.out)
    log("usage traced for %d vulnerable packages -> %s" % (len(usage), a.out))


if __name__ == "__main__":
    main()

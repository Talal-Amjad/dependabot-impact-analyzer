#!/usr/bin/env python3
"""Stage 4 - combine inventory + advisories + usage into per-package findings with risk ratings.

For each vulnerable package this computes:
  * recommended fix version and fix strategy (lockfile refresh / manifest bump / parent upgrade)
  * upgrade (breaking-change) risk from semver distance, engine/peer compatibility, deprecation
  * project risk rating (Critical/High/Medium/Low) = advisory severity adjusted for exposure
  * the test plan (commands, test files, manual checks)

Usage: assess_risk.py inventory.json advisories.json usage.json --out analysis.json [--offline]
"""
import argparse
import json
import os
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (bump_type, cmp_versions, dump_json, load_json, log, max_version,  # noqa: E402
                    norm_pkg, npm_min_version, npm_satisfies, pep440_min_version,
                    pep440_satisfies, sev_index, sev_name)
from fetch_advisories import http  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
HINTS = (load_json(os.path.join(HERE, "..", "assets", "area-hints.json"), {}) or {})


def registry_meta(eco, name, version, offline):
    """Metadata of the *fix* version (engines, peers, deprecation, python requirement)."""
    if offline or not version:
        return None
    try:
        if eco == "npm":
            d, _ = http("https://registry.npmjs.org/%s/%s" % (urllib.parse.quote(name, safe="@"), version),
                        timeout=25)
            return {"engines": d.get("engines") or {}, "peers": d.get("peerDependencies") or {},
                    "deprecated": d.get("deprecated"), "bin": d.get("bin")}
        if eco == "pypi":
            d, _ = http("https://pypi.org/pypi/%s/%s/json" % (urllib.parse.quote(name), version), timeout=25)
            info = d.get("info") or {}
            return {"requires_python": info.get("requires_python"),
                    "requires_dist": info.get("requires_dist") or [], "deprecated": None,
                    "yanked": bool(info.get("yanked"))}
    except Exception as exc:  # noqa: BLE001
        log("  registry lookup failed for %s@%s: %s" % (name, version, exc))
    return None


def fix_strategy(comp, pkg, rec):
    eco, name = comp["ecosystem"], pkg["name"]
    by = {}
    for p in comp["packages"]:
        by.setdefault(norm_pkg(p["name"], eco), []).append(p)
    if rec is None:
        return {"kind": "no-fix", "commands": [], "manifest_change": False,
                "notes": ["No patched version is published yet. Mitigate (config/WAF/feature flag), pin "
                          "to a safe alternative, or accept the risk with a tracking issue."]}
    notes, cmds, manifest_change, kind = [], [], False, "lockfile-refresh"
    if eco == "npm":
        if pkg["direct"]:
            spec = pkg.get("specifier")
            if spec and not npm_satisfies(rec, spec):
                manifest_change, kind = True, "manifest-bump"
                notes.append("package.json declares '%s', which excludes %s: the manifest must change." % (spec, rec))
                cmds.append("npm install %s@%s" % (name, rec))
            else:
                cmds.append("npm update %s   # lockfile only; range '%s' already allows %s" % (name, spec, rec))
        else:
            blockers = []
            for dn in pkg.get("dependents", []):
                for dp in by.get(norm_pkg(dn, eco), []):
                    rng = (dp.get("requires") or {}).get(name)
                    if rng and not npm_satisfies(rec, rng):
                        blockers.append("%s@%s requires %s@'%s'" % (dp["name"], dp["version"], name, rng))
            if blockers:
                manifest_change, kind = True, "parent-upgrade"
                notes.append("Parents pin the vulnerable range: " + "; ".join(sorted(set(blockers))[:4]))
                cmds.append("npm install <direct-parent>@latest   # preferred: let the parent release adopt the fix")
                cmds.append("# fallback: add to package.json  \"overrides\": { \"%s\": \"%s\" }  (then npm install)" % (name, rec))
            else:
                cmds.append("npm update %s   # transitive; parents' ranges already allow %s" % (name, rec))
    elif eco == "pypi":
        spec = pkg.get("specifier")
        uv = comp.get("lockfile") == "uv.lock"
        poetry = comp.get("lockfile") == "poetry.lock"
        if pkg["direct"] and spec and not pep440_satisfies(rec, spec):
            manifest_change, kind = True, "manifest-bump"
            notes.append("pyproject declares '%s' which excludes %s." % (spec, rec))
        cmds.append(("uv lock --upgrade-package %s && uv sync" % name) if uv else
                    ("poetry update %s" % name) if poetry else "pip install --upgrade '%s>=%s'" % (name, rec))
        if not pkg["direct"]:
            notes.append("Transitive dependency: upgrading the lock only works if the parent's constraints allow %s." % rec)
    elif eco == "go":
        cmds.append("go get %s@v%s && go mod tidy" % (name, rec))
        kind = "manifest-bump"
        manifest_change = True
    elif eco == "cargo":
        cmds.append("cargo update -p %s --precise %s" % (name, rec))
    elif eco == "composer":
        cmds.append("composer update %s" % name)
    elif eco == "rubygems":
        cmds.append("bundle update %s" % name)
    elif eco == "maven":
        cmds.append("# set %s version to %s in pom.xml / build.gradle" % (name, rec))
        kind, manifest_change = "manifest-bump", True
    elif eco == "nuget":
        cmds.append("dotnet add package %s --version %s" % (name, rec))
        kind, manifest_change = "manifest-bump", True
    elif eco == "pub":
        cmds.append("dart pub upgrade %s" % name)
    else:
        cmds.append("# update %s to %s using your package manager" % (name, rec))
    return {"kind": kind, "commands": cmds, "manifest_change": manifest_change, "notes": notes}


def compat_checks(comp, pkg, rec, meta):
    """Return (score_points, reasons[], flags{})."""
    pts, reasons, flags = 0, [], {}
    if not meta:
        return pts, reasons, flags
    if meta.get("deprecated"):
        pts += 1
        reasons.append("Fix version %s is marked deprecated on the registry: %s" % (rec, str(meta["deprecated"])[:120]))
    if meta.get("yanked"):
        pts += 2
        reasons.append("Fix version is yanked on PyPI.")
    if comp["ecosystem"] == "npm":
        node = (comp.get("engines") or {}).get("node")
        need = (meta.get("engines") or {}).get("node")
        low = npm_min_version(node) if node else None
        if need and low and not npm_satisfies(low, need):
            pts += 3
            flags["engine_conflict"] = True
            reasons.append("Fix needs Node '%s' but project allows from %s (engines.node '%s')." % (need, low, node))
        installed = {p["name"]: p["version"] for p in comp["packages"]}
        for peer, rng in (meta.get("peers") or {}).items():
            have = installed.get(peer)
            if have and not npm_satisfies(have, rng):
                pts += 2
                flags["peer_conflict"] = True
                reasons.append("Peer dependency conflict: fix wants %s '%s', project has %s." % (peer, rng, have))
    if comp["ecosystem"] == "pypi":
        need = meta.get("requires_python")
        low = pep440_min_version(comp.get("requires_python"))
        if need and low and not pep440_satisfies(low, need):
            pts += 3
            flags["python_conflict"] = True
            reasons.append("Fix needs Python '%s' but project allows from %s." % (need, low))
    return pts, reasons, flags


def breaking_assessment(comp, pkg, rec, strat, usage, meta):
    if rec is None:
        return {"level": "n/a", "likelihood": "unknown (no fix published)", "score": 0,
                "reasons": ["No patched version exists, so the upgrade impact cannot be judged yet."],
                "bump": "unknown"}
    bump = bump_type(pkg["version"], rec)
    pts, reasons = 0, []
    if bump == "major":
        pts += 3
        reasons.append("Major version jump %s -> %s: semver permits breaking API/behaviour changes." % (pkg["version"], rec))
    elif bump == "minor":
        pts += 1
        reasons.append("Minor bump %s -> %s: new features, normally backwards compatible." % (pkg["version"], rec))
    elif bump == "patch":
        reasons.append("Patch bump %s -> %s: bug/security fix only by convention." % (pkg["version"], rec))
    if pkg["version"].startswith("0.") and bump != "patch":
        reasons.append("Pre-1.0 package: minor versions may contain breaking changes.")
    extra, rr, flags = compat_checks(comp, pkg, rec, meta)
    pts += extra
    reasons += rr
    if strat["kind"] == "parent-upgrade":
        pts += 2
        reasons.append("Requires upgrading a parent package or forcing an override, which widens the blast radius.")
    elif strat["kind"] == "lockfile-refresh" and not pkg["direct"]:
        pts = max(0, pts - 1)
        reasons.append("Transitive and within declared ranges: only the lockfile changes.")
    if usage and pkg["direct"] and not pkg.get("dev") and usage["blast_radius"] in ("app-wide", "broad"):
        pts += 1
        reasons.append("Package is used %s (%d source files): more code paths to regress." % (
            usage["blast_radius"], usage["source_files_using"]))
    level = "low" if pts <= 1 else "medium" if pts <= 3 else "high"
    likelihood = {"low": "unlikely", "medium": "possible", "high": "likely"}[level]
    return {"level": level, "likelihood": likelihood, "score": pts, "reasons": reasons, "bump": bump,
            "flags": flags}


def project_risk(advs, pkg, usage):
    base = max(sev_index(a["severity"]) for a in advs)
    idx, why = base, ["Highest advisory severity: %s." % sev_name(base).upper()]
    if pkg.get("dev"):
        idx -= 1
        why.append("Dev/build-time dependency only: not shipped to production (-1).")
    elif usage and usage["usage_found"] and not any(not f["is_test"] for f in usage["files"]) \
            and not usage["config_refs"]:
        idx -= 1
        why.append("Only referenced from test code (-1).")
    if usage and not usage["usage_found"] and not pkg.get("dev"):
        why.append("No direct import found in this repo; reachability through other packages unproven, "
                   "so the rating is NOT lowered.")
    if usage and usage["blast_radius"] == "app-wide" and not pkg.get("dev"):
        why.append("Runtime package with app-wide reach.")
    return sev_name(max(0, idx)), why


def test_plan(comp, pkg, usage, cmds):
    plan = {"commands": cmds, "test_files": [], "manual_checks": [], "areas": []}
    hint = HINTS.get(pkg["name"].lower()) or HINTS.get(norm_pkg(pkg["name"], comp["ecosystem"]))
    roots = [pkg["name"]] + (usage["roots"] if usage else [])
    for r in roots[1:]:
        h2 = HINTS.get(r.lower())
        if h2 and not hint:
            hint = h2
    if hint:
        plan["areas"] = hint["areas"]
        plan["manual_checks"] = hint["checks"]
    if usage:
        seen = []
        for k in ("direct", "by_import", "by_name"):
            for t in usage["tests"][k]:
                if t not in seen:
                    seen.append(t)
                    plan["test_files"].append({"file": t, "relation": {
                        "direct": "uses the package itself", "by_import": "imports an affected file",
                        "by_name": "name matches an affected file (heuristic)"}[k]})
        if not plan["test_files"] and usage["usage_found"]:
            plan["manual_checks"].append("No automated test imports the affected files: add or run manual "
                                         "checks for the modules listed above.")
        if usage["blast_radius"] in ("app-wide", "broad"):
            plan["manual_checks"].append("Run the FULL test-suite plus a smoke test of the production build.")
    return plan


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inventory")
    ap.add_argument("advisories")
    ap.add_argument("usage")
    ap.add_argument("--out", default="analysis.json")
    ap.add_argument("--offline", action="store_true", help="skip registry compatibility lookups")
    a = ap.parse_args()
    inv, adv, use = load_json(a.inventory), load_json(a.advisories), load_json(a.usage)
    comps = {c["id"]: c for c in inv["components"]}
    groups = {}
    for r in adv["advisories"]:
        groups.setdefault((r["component"], r["package"], r["installed"]), []).append(r)
    findings = []
    for (cid, name, ver), advs in groups.items():
        comp = comps.get(cid)
        if not comp:
            continue
        pkg = next((p for p in comp["packages"] if p["name"] == name and p["version"] == ver), None) or \
            {"name": name, "version": ver or "?", "direct": True, "dev": False,
             "dependents": [], "path": [name], "specifier": None}
        rec = None
        patched = [x["patched_version"] for x in advs]
        no_fix = [x for x in advs if not x["patched_version"]]
        if patched and not no_fix:
            rec = max_version(patched)
        elif patched and no_fix:
            rec = max_version([p for p in patched if p])  # partial fix available
        usage = use["usage"].get("%s::%s@%s" % (cid, name, ver))
        strat = fix_strategy(comp, pkg, rec)
        if no_fix and rec:
            strat["notes"].append("%d advisory(ies) have no patched release; %s only fixes the others." % (len(no_fix), rec))
        meta = registry_meta(comp["ecosystem"], name, rec, a.offline)
        brk = breaking_assessment(comp, pkg, rec, strat, usage, meta)
        rating, why = project_risk(advs, pkg, usage)
        plan = test_plan(comp, pkg, usage, use["test_commands"].get(cid, []))
        findings.append({
            "key": "%s::%s@%s" % (cid, name, ver), "component": cid, "component_dir": comp["dir"],
            "ecosystem": comp["ecosystem"], "package": name, "installed": pkg["version"],
            "recommended": rec, "direct": pkg["direct"], "dev": bool(pkg.get("dev")),
            "dependency_path": pkg.get("path") or [name], "specifier": pkg.get("specifier"),
            "advisory_severity": sev_name(max(sev_index(x["severity"]) for x in advs)),
            "risk": rating, "risk_reasons": why, "advisories": advs, "fix": strat, "breaking": brk,
            "usage": usage, "test_plan": plan,
            "dependabot_prs": [pr for x in advs for pr in x.get("dependabot_prs", [])][:3],
            "fix_covers_all_advisories": not no_fix,
        })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    bo = {"high": 0, "n/a": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["risk"]], bo.get(f["breaking"]["level"], 3), f["package"]))
    summary = {"total_findings": len(findings), "total_advisories": len(adv["advisories"]),
               "by_risk": {k: sum(1 for f in findings if f["risk"] == k) for k in order},
               "by_breaking": {k: sum(1 for f in findings if f["breaking"]["level"] == k) for k in bo}}
    import hashlib
    fp_src = json.dumps([[f["component"], f["package"], f.get("installed"), f["risk"], f["breaking"]["level"],
                          sorted(str(x.get("id")) for x in f.get("advisories", []))] for f in findings],
                        sort_keys=True)
    out = {"meta": {"repo": inv["repo_name"], "generated": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                    "source": inv.get("source"),
                    "fingerprint": hashlib.sha256(fp_src.encode()).hexdigest()[:12],
                    "advisory_source": adv["source"], "warnings": adv.get("warnings", []),
                    "authenticated": adv.get("authenticated"), "offline": a.offline,
                    "dependabot_config": inv.get("dependabot_config"),
                    "infra": inv.get("infra")},
           "summary": summary, "components": [
               dict({k: c.get(k) for k in ("id", "dir", "ecosystem", "manifest", "lockfile", "notes")},
                    package_count=len(c["packages"]), direct_count=sum(1 for p in c["packages"] if p["direct"]))
               for c in inv["components"]],
           "findings": findings}
    dump_json(out, a.out)
    log("analysis: %d findings -> %s  %s" % (len(findings), a.out, summary["by_risk"]))


if __name__ == "__main__":
    main()

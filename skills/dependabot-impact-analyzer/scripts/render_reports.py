#!/usr/bin/env python3
"""Stage 5 - render the two deliverables from analysis.json.

  dependabot-impact-report.md/.pdf        narrative report (summary, regression scope, details, test plan)
  dependabot-impact-tree.md/.pdf          tree views (by component, and by feature/module)

Optional --notes notes.json lets the agent add judgement that scripts cannot compute
(changelog findings, breaking-change overrides, extra tests). Format:
  { "<component_id>::<package>" | "<package>": {
        "changelog": "text", "breaking_level": "low|medium|high", "breaking_reasons": ["..."],
        "risk": "critical|high|medium|low", "risk_reason": "...", "extra_tests": ["..."],
        "api_usage_findings": ["file:line - uses removed API X"] } }

Usage: render_reports.py analysis.json [--notes notes.json] [--outdir .]
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load_json, log  # noqa: E402

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
BICON = {"high": "🔴", "medium": "🟠", "low": "🟢", "n/a": "⚪"}
BREAK_TXT = {"low": "Unlikely", "medium": "Possible", "high": "Likely", "n/a": "Unknown (no fix yet)"}


def apply_notes(findings, notes):
    for f in findings:
        n = (notes.get(f["key"]) or notes.get("%s::%s" % (f["component"], f["package"])) or
             notes.get("%s@%s" % (f["package"], f["installed"])) or notes.get(f["package"]) or {})
        f["notes"] = n
        if n.get("breaking_level"):
            f["breaking"]["level"] = n["breaking_level"]
            f["breaking"]["likelihood"] = BREAK_TXT[n["breaking_level"]].lower()
            f["breaking"]["reasons"] = f["breaking"]["reasons"] + [
                "Agent review: " + r for r in n.get("breaking_reasons", [])]
        elif n.get("breaking_reasons"):
            f["breaking"]["reasons"] = f["breaking"]["reasons"] + ["Agent review: " + r for r in n["breaking_reasons"]]
        if n.get("risk"):
            f["risk"] = n["risk"]
            f["risk_reasons"] = f["risk_reasons"] + ["Agent review: " + n.get("risk_reason", "risk adjusted")]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    bo = {"high": 0, "n/a": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["risk"]], bo.get(f["breaking"]["level"], 3), f["package"]))
    return findings


def adv_links(advs):
    out = []
    for a in advs:
        label = a.get("ghsa_id") or a.get("id")
        ref = ("[%s](%s)" % (label, a["url"])) if a.get("url") else str(label)
        if a.get("cve_id"):
            ref += " / " + a["cve_id"]
        out.append(ref)
    return ", ".join(out)


def scope_text(f):
    return ("direct" if f["direct"] else "transitive") + ", " + ("dev/build-only" if f["dev"] else "runtime")


def merge_order(findings):
    """Suggested order to merge Dependabot PRs: low breaking risk first, then by severity."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    bo = {"low": 0, "medium": 1, "n/a": 2, "high": 3}
    return sorted(findings, key=lambda f: (bo.get(f["breaking"]["level"], 2), order[f["risk"]], f["package"]))



RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_FEATURES = None
GENERIC_FEATURES = {"Dashboard / Main UI", "API layer / Endpoints / Request handling",
                    "Shared libraries / Utilities", "Build / Tooling / CI"}


def features():
    global _FEATURES
    if _FEATURES is None:
        d = load_json(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets",
                                   "feature-areas.json"), {}) or {}
        _FEATURES = d.get("features", [])
    return _FEATURES


def classify(path):
    """Return the product feature names a file path belongs to (most specific first)."""
    low = path.lower()
    segs = [x for x in re.split(r"[/\\]", low) if x]
    if segs:
        segs[-1] = re.sub(r"\.(test|spec)$", "", os.path.splitext(segs[-1])[0])
    toks = set(segs)
    for sg in segs:
        toks.update(t for t in re.split(r"[-_.\[\]()@]+", sg) if t)
    hits = [f["name"] for f in features() if any(k in toks for k in f["keywords"])]
    specific = [h for h in hits if h not in GENERIC_FEATURES]
    return (specific or hits)[:2]


def scenarios_for(name):
    for f in features():
        if f["name"] == name:
            return f["scenarios"]
    return []


def regression_scope(an):
    """{component_dir: {"features": {name: {...}}, "whole": [...], "commands": [...]}}"""
    out = {}
    for f in an["findings"]:
        cd = f["component_dir"]
        comp = out.setdefault(cd, {"features": {}, "whole": [], "commands": f["test_plan"]["commands"]})
        u = f["usage"] or {}
        mods = [m for m in u.get("modules", []) if m["files"]]
        if not mods:
            comp["whole"].append(f)
            continue
        for m in mods:
            for path in m["files"]:
                for feat in classify(path) or ["Other: " + m["module"]]:
                    e = comp["features"].setdefault(feat, {"name": feat, "files": set(), "modules": set(),
                                                          "tests": set(), "findings": {}, "checks": set()})
                    e["files"].add(path)
                    e["modules"].add(m["module"])
                    e["tests"].update(m["tests"])
                    e["findings"][f["key"]] = f
                    e["checks"].update(f["test_plan"]["manual_checks"][:2])
    return out


def render_regression(an):
    scope = regression_scope(an)
    L = []
    w = L.append
    w("## 2. Regression testing scope: which features and modules to retest\n")
    if not scope:
        w("Nothing to retest: no vulnerable packages were found.\n")
        return L
    w("Retest these **product features** (highest risk first). Each one is listed because its code **imports a "
      "vulnerable package** (directly or through the dependency that pulls it in). Feature names are inferred "
      "from file paths; adjust `assets/feature-areas.json` to match your product. "
      "**No automated test found** means test it manually.\n")
    for cd in sorted(scope):
        comp = scope[cd]
        w("### `%s`\n" % cd)
        rows = sorted(comp["features"].values(),
                      key=lambda e: (min(RANK[x["risk"]] for x in e["findings"].values()), -len(e["files"]), e["name"]))
        if rows:
            gaps = sum(1 for e in rows if not e["tests"])
            w("**%d feature area(s) to retest, %d with no automated test.**\n" % (len(rows), gaps))
            w("| Priority | Feature to test | What to test | Triggered by | Code affected | Automated tests |")
            w("|---|---|---|---|---|---|")
            for e in rows:
                fl = list(e["findings"].values())
                worst = min(fl, key=lambda x: RANK[x["risk"]])["risk"]
                sc = (scenarios_for(e["name"]) or ["Exercise this feature end to end"])[:5]
                sc = sc + sorted(e["checks"])[:2]
                trig = "<br>".join(sorted({"`%s` · %s" % (x["package"], x["risk"]) for x in fl}))
                mods = sorted(e["modules"])
                code = "<br>".join("`%s`" % m for m in mods[:3]) + (
                    "<br>… +%d more" % (len(mods) - 3) if len(mods) > 3 else "") + "<br>(%d files)" % len(e["files"])
                tests = sorted(e["tests"])
                ttxt = ("<br>".join("`%s`" % t for t in tests[:4]) + ("<br>… +%d more" % (len(tests) - 4)
                                                                    if len(tests) > 4 else "")) if tests \
                    else "⚠️ **No automated test found**"
                w("| %s %s | **%s** | %s | %s | %s | %s |" % (ICON[worst], worst.capitalize(), e["name"],
                                                          "<br>".join("☐ " + x for x in sc), trig, code, ttxt))
            w("")
        if comp["whole"]:
            for f in comp["whole"]:
                areas = f["test_plan"]["areas"] or ["every feature of this component"]
                w("- **Whole component `%s`**: `%s` (%s risk) has no direct import in the code, so it is loaded "
                  "indirectly. Retest: %s." % (cd, f["package"], f["risk"], "; ".join(areas)))
            w("")
        if comp["commands"]:
            w("**Automated checks to run for this component:**\n")
            for c in comp["commands"]:
                w("- [ ] `%s`  _(in `%s`, %s)_" % (c["command"], c["cwd"], c["purpose"]))
            w("")
    return L


def render_report(an):
    m, s, fs = an["meta"], an["summary"], an["findings"]
    L = []
    w = L.append
    w("# Dependabot Vulnerability Impact Report — %s\n" % m["repo"])
    src = m.get("source") or {}
    if src.get("sha"):
        w("**Analyzed:** branch `%s` @ commit `%s`  " % (src.get("branch"), src["sha"][:10]))
        w("**Result fingerprint:** `%s` (same commit + same advisory data = same fingerprint)\n" % m.get("fingerprint"))
    else:
        w("**Analyzed:** working folder (not a pinned commit)  ")
        w("**Result fingerprint:** `%s`\n" % m.get("fingerprint"))
    w("_Run info (excluded when comparing runs): generated %s · advisory source: %s%s · where: %s_\n" % (
        m["generated"], m["advisory_source"], " + your GitHub login" if m.get("authenticated") else " (public data, no login used)",
        src.get("label", "local folder")))
    w("## 1. Executive summary\n")
    if not fs:
        w("**No known vulnerabilities were found** in the scanned manifests. See *Coverage* for what was checked.\n")
    else:
        w("**%d vulnerable package(s)** carrying **%d advisory(ies)** across **%d component(s)**.\n" % (
            s["total_findings"], s["total_advisories"], len({f["component"] for f in fs})))
        w("| Project risk | Count |   | Breaking change on fix | Count |")
        w("|---|---:|---|---|---:|")
        rk, bk = list(s["by_risk"].items()), [("high", s["by_breaking"].get("high", 0)),
                                              ("medium", s["by_breaking"].get("medium", 0)),
                                              ("low", s["by_breaking"].get("low", 0)),
                                              ("n/a", s["by_breaking"].get("n/a", 0))]
        for i in range(4):
            w("| %s %s | %d |   | %s %s | %d |" % (ICON[rk[i][0]], rk[i][0].capitalize(), rk[i][1],
                                                  BICON[bk[i][0]], BREAK_TXT[bk[i][0]], bk[i][1]))
        w("")
        w("### Findings at a glance\n")
        w("| # | Risk | Package | Component | Installed → Fix | Scope | Breaking? | Blast radius | Fix type |")
        w("|---|---|---|---|---|---|---|---|---|")
        for i, f in enumerate(fs, 1):
            u = f["usage"] or {}
            w("| %d | %s %s | `%s` | `%s` | %s → %s | %s | %s %s | %s | %s |" % (
                i, ICON[f["risk"]], f["risk"].capitalize(), f["package"], f["component_dir"], f["installed"],
                f["recommended"] or "**no fix**", scope_text(f), BICON[f["breaking"]["level"]],
                BREAK_TXT[f["breaking"]["level"]], u.get("blast_radius", "n/a"), f["fix"]["kind"]))
        w("")
        w("### Suggested merge / test order\n")
        w("Low-breaking-risk fixes first (quick wins), riskiest last so they get the most testing time.\n")
        for i, f in enumerate(merge_order(fs), 1):
            prs = ", ".join("[#%s](%s)" % (p["number"], p["url"]) for p in f["dependabot_prs"])
            w("%d. `%s` %s → %s — %s risk, breaking: %s%s" % (
                i, f["package"], f["installed"], f["recommended"] or "n/a", f["risk"], f["breaking"]["likelihood"],
                (" (Dependabot PR " + prs + ")") if prs else ""))
        w("")
    L.extend(render_regression(an))
    w("## 3. Vulnerability details\n")
    for i, f in enumerate(fs, 1):
        u, n = f["usage"], f.get("notes") or {}
        w("### 3.%d %s %s — `%s` %s → %s\n" % (i, ICON[f["risk"]], f["risk"].upper(), f["package"],
                                             f["installed"], f["recommended"] or "no fix available"))
        w("| | |\n|---|---|")
        w("| Component | `%s` (%s) |" % (f["component_dir"], f["ecosystem"]))
        w("| Dependency type | %s |" % scope_text(f))
        w("| Dependency path | %s |" % " → ".join("`%s`" % x for x in f["dependency_path"]))
        w("| Advisory severity | %s %s |" % (ICON[f["advisory_severity"]], f["advisory_severity"].capitalize()))
        w("| **Project risk** | **%s %s** |" % (ICON[f["risk"]], f["risk"].capitalize()))
        w("| **Breaking change?** | **%s %s** (upgrade type: %s) |" % (
            BICON[f["breaking"]["level"]], BREAK_TXT[f["breaking"]["level"]], f["breaking"].get("bump")))
        if f["dependabot_prs"]:
            w("| Dependabot PR | %s |" % ", ".join("[#%s %s](%s)" % (p["number"], p["title"][:60], p["url"])
                                                  for p in f["dependabot_prs"]))
        w("")
        w("**Advisories**\n")
        for a in f["advisories"]:
            score = (" · CVSS %s" % a["cvss_score"]) if a.get("cvss_score") else ""
            w("- %s — *%s* (%s%s)" % (adv_links([a]), a["summary"] or "no summary", a["severity"], score))
            extra = []
            if a.get("vulnerable_range"):
                extra.append("affected: `%s`" % a["vulnerable_range"])
            extra.append("fixed in: `%s`" % (a["patched_version"] or "none yet"))
            if a.get("cwes"):
                extra.append("CWE: " + ", ".join(c for c in a["cwes"] if c))
            w("  - " + " · ".join(extra))
        w("")
        w("**Why this risk rating**\n")
        for r in f["risk_reasons"]:
            w("- " + r)
        w("")
        w("**Fix** (%s)\n" % f["fix"]["kind"])
        if f["fix"]["commands"]:
            w("```bash\n" + "\n".join(f["fix"]["commands"]) + "\n```")
        for t in f["fix"]["notes"]:
            w("- " + t)
        w("")
        w("**Breaking-change assessment — %s**\n" % BREAK_TXT[f["breaking"]["level"]])
        for r in f["breaking"]["reasons"]:
            w("- " + r)
        if n.get("changelog"):
            w("- Changelog/release notes: " + n["changelog"])
        for x in n.get("api_usage_findings", []):
            w("- ⚠️ " + x)
        w("")
        w("**Affected modules / code**\n")
        if u and (u["modules"] or u["config_refs"]):
            if not f["direct"] and u["roots"]:
                w("_Transitive: reached through %s._\n" % ", ".join("`%s`" % r for r in u["roots"]))
            w("Blast radius: **%s** (%d of %d source files)\n" % (u["blast_radius"], u["source_files_using"],
                                                                 u["source_files_total"]))
            w("| Module | Files | Example usage |\n|---|---:|---|")
            for md in [x for x in u["modules"] if x["files"]][:12]:
                ex = next((fl for fl in u["files"] if fl["module"] == md["module"] and not fl["is_test"]), None)
                exs = ("`%s:%d`" % (ex["file"], ex["hits"][0]["line"])) if ex else ""
                w("| `%s` | %d | %s |" % (md["module"], len(md["files"]), exs))
            if len([x for x in u["modules"] if x["files"]]) > 12:
                w("| … more | | |")
            for c in u["config_refs"][:5]:
                w("\n- Config/script: `%s` — `%s`" % (c["file"], c["text"]))
        else:
            w("No direct usage found in source files. %s" % (
                "It is a dev/build tool, so impact is limited to developer machines and CI." if f["dev"] else
                "It is likely used indirectly by another dependency; treat the whole component as affected."))
        w("")
        tp = f["test_plan"]
        w("**What to test before production**\n")
        if tp["areas"]:
            w("Areas: " + "; ".join(tp["areas"]) + "\n")
        for c in tp["commands"]:
            w("- [ ] `%s` (in `%s`) — %s" % (c["command"], c["cwd"], c["purpose"]))
        for t in tp["test_files"][:10]:
            w("- [ ] `%s` — %s" % (t["file"], t["relation"]))
        for c in tp["manual_checks"]:
            w("- [ ] " + c)
        for c in n.get("extra_tests", []):
            w("- [ ] " + c)
        w("")
        w("---\n")
    w("## 4. Coverage and limits\n")
    w("- Components scanned: " + ", ".join("`%s` (%s)" % (c["dir"], c["ecosystem"]) for c in an["components"]))
    for c in an["components"]:
        for note in c.get("notes") or []:
            w("- `%s`: %s" % (c["dir"], note))
    for x in m.get("warnings", []):
        w("- ⚠️ " + x)
    infra = m.get("infra") or {}
    if infra.get("docker") or infra.get("actions"):
        w("- Docker images and GitHub Actions are listed in the JSON but are **not** CVE-scanned "
          "(%d images, %d action refs)." % (len(infra.get("docker", [])), len(infra.get("actions", []))))
    w("- Usage tracing is static (imports/config text). Dynamic imports, reflection and runtime plugin loading "
      "can hide usage; module and test mapping is heuristic.")
    w("- Breaking-change levels combine semver distance with registry metadata; **read the changelog** "
      "for major bumps before merging.")
    w("")
    return "\n".join(L)


def render_tree(an):
    fs = an["findings"]
    m = an["meta"]
    L = []
    w = L.append
    w("# Dependabot Impact Tree — %s\n" % m["repo"])
    w("Legend: 🔴 critical · 🟠 high · 🟡 medium · 🟢 low risk   |   ⚡ breaking change: likely / possible / unlikely\n")
    w("## A. By component → vulnerability\n")
    w("```")
    comps = {}
    for f in fs:
        comps.setdefault(f["component"], []).append(f)
    allc = [c["id"] for c in an["components"]]
    cs = [c for c in allc if c in comps] or []
    w("%s  (%d components with findings · %d vulnerable packages)" % (m["repo"], len(cs), len(fs)))
    for ci, cid in enumerate(cs):
        last_c = ci == len(cs) - 1
        pre = "    " if last_c else "│   "
        info = next(c for c in an["components"] if c["id"] == cid)
        w("%s── %s [%s]" % ("└" if last_c else "├", info["dir"], info["ecosystem"]))
        items = comps[cid]
        for fi, f in enumerate(items):
            last_f = fi == len(items) - 1
            p2 = pre + ("    " if last_f else "│   ")
            w("%s%s── %s %s %s  %s → %s   ⚡%s" % (pre, "└" if last_f else "├", ICON[f["risk"]],
                                                f["risk"].upper(), f["package"], f["installed"],
                                                f["recommended"] or "no fix", BREAK_TXT[f["breaking"]["level"]].lower()))
            u = f["usage"] or {}
            branches = []
            branches.append(("Advisories", [("%s %s — %s" % (a.get("ghsa_id") or a["id"], a["severity"],
                                                             (a["summary"] or "")[:70])) for a in f["advisories"]]))
            branches.append(("Why", ["%s · %s" % (scope_text(f), " → ".join(f["dependency_path"]))]))
            branches.append(("Fix", [c.split("   #")[0] for c in f["fix"]["commands"][:2]]))
            mods = []
            for md in [x for x in u.get("modules", []) if x["files"]][:8]:
                mods.append("%s  (%d file%s)" % (md["module"], len(md["files"]), "" if len(md["files"]) == 1 else "s"))
            if u.get("config_refs"):
                mods.append("config/scripts: " + ", ".join(sorted({c["file"] for c in u["config_refs"]})[:3]))
            branches.append(("Affected modules [%s]" % u.get("blast_radius", "n/a"), mods or ["(no direct usage found)"]))
            tests = [t["file"] for t in f["test_plan"]["test_files"][:6]] + \
                    ["run: " + c["command"] for c in f["test_plan"]["commands"][:4]]
            branches.append(("Test", tests or ["(no automated tests found — manual checks)"]))
            branches.append(("Breaking-change signals", f["breaking"]["reasons"][:3] or ["none"]))
            for bi, (title, leaves) in enumerate(branches):
                last_b = bi == len(branches) - 1
                w("%s%s── %s" % (p2, "└" if last_b else "├", title))
                p3 = p2 + ("    " if last_b else "│   ")
                for li, leaf in enumerate(leaves):
                    w("%s%s── %s" % (p3, "└" if li == len(leaves) - 1 else "├", leaf))
    w("```\n")
    w("## B. Regression test map: feature -> vulnerable packages -> tests (what to retest)\n")
    scope = regression_scope(an)
    w("```")
    w("%s" % m["repo"])
    cds = sorted(scope)
    for ci, cd in enumerate(cds):
        last_c = ci == len(cds) - 1
        pre = "    " if last_c else "│   "
        w("%s── %s" % ("└" if last_c else "├", cd))
        comp = scope[cd]
        rows = sorted(comp["features"].values(),
                      key=lambda e: (min(RANK[x["risk"]] for x in e["findings"].values()), -len(e["files"]), e["name"]))
        extra = ["WHOLE COMPONENT (indirect use): %s" % ", ".join(sorted({f["package"] for f in comp["whole"]}))] \
            if comp["whole"] else []
        total = len(rows) + len(extra)
        for ri, e in enumerate(rows):
            last_r = ri == total - 1
            fl = list(e["findings"].values())
            worst = min(fl, key=lambda x: RANK[x["risk"]])["risk"]
            w("%s%s── %s %s  (%d file%s)" % (pre, "└" if last_r else "├", ICON[worst], e["name"], len(e["files"]),
                                           "" if len(e["files"]) == 1 else "s"))
            p2 = pre + ("    " if last_r else "│   ")
            leaves = ["%s %s %s → %s  ⚡%s" % (ICON[f["risk"]], f["package"], f["installed"],
                                              f["recommended"] or "n/a", BREAK_TXT[f["breaking"]["level"]].lower())
                      for f in fl]
            leaves.append("code: " + ", ".join(sorted(e["modules"])[:3]) + ("…" if len(e["modules"]) > 3 else ""))
            leaves += ["☐ " + x for x in (scenarios_for(e["name"]) or [])[:4]]
            leaves.append(("tests: " + ", ".join(sorted(e["tests"])[:3]) + ("…" if len(e["tests"]) > 3 else ""))
                          if e["tests"] else "tests: ⚠ NONE FOUND - test this feature manually")
            for li, leaf in enumerate(leaves):
                w("%s%s── %s" % (p2, "└" if li == len(leaves) - 1 else "├", leaf))
        for xi, x in enumerate(extra):
            w("%s└── ⚠ %s" % (pre, x))
    w("```\n")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("analysis")
    ap.add_argument("--notes")
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--no-pdf", action="store_true", help="write Markdown only (skip PDF)")
    ap.add_argument("--with-tree", action="store_true", help="also write the optional tree view (off by default)")
    a = ap.parse_args()
    an = load_json(a.analysis)
    if not an:
        sys.exit("error: cannot read " + a.analysis)
    notes = load_json(a.notes, {}) if a.notes else {}
    an["findings"] = apply_notes(an["findings"], notes or {})
    os.makedirs(a.outdir, exist_ok=True)
    rp = os.path.join(a.outdir, "dependabot-impact-report.md")
    open(rp, "w", encoding="utf-8").write(render_report(an))
    files = [rp]
    if a.with_tree:
        tp = os.path.join(a.outdir, "dependabot-impact-tree.md")
        open(tp, "w", encoding="utf-8").write(render_tree(an))
        files.append(tp)
    log("wrote " + " and ".join(files))
    if not a.no_pdf:
        from render_pdf import convert
        for md in files:
            try:
                convert(md)
            except Exception as exc:  # noqa: BLE001  PDF is a convenience: never fail the analysis
                log("PDF export skipped for %s: %s" % (md, exc))


if __name__ == "__main__":
    main()

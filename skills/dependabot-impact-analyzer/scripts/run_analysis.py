#!/usr/bin/env python3
"""Run the whole pipeline: inventory -> advisories -> usage -> risk -> reports.

Usage:
  run_analysis.py <repo> [--from local|github|working-tree] [--out DIR] [--source auto|dependabot|ghsa|osv|npm]
                  [--alerts alerts.json] [--repo-slug owner/name] [--prs prs.json] [--module-depth 4]
                  [--offline] [--use-gh-auth] [--verify-identical]

--from current       the branch checked out right now (committed state only)
--from local         (default, recommended) default branch of the local clone, exact committed snapshot
--from github        default branch on GitHub, fresh shallow clone (needs <repo> to have a GitHub origin or
                     --repo-slug). Same commit => identical report content as `local`.
--from working-tree  the folder as it is on disk, uncommitted changes included (not reproducible)
--use-gh-auth        OPT-IN only: use YOUR GitHub login for Dependabot alerts. Never on by default.
--verify-identical   run local AND github and compare result fingerprints (proves they match)

Writes into DIR (default: ./dependabot-impact-output):
  inventory.json advisories.json usage.json analysis.json
  dependabot-impact-report.md/.pdf  dependabot-impact-tree.md/.pdf (+ .html)
Re-render after adding agent notes with:  render_reports.py DIR/analysis.json --notes notes.json --outdir DIR
"""
import argparse
import os
import json
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def run(script, *args):
    cmd = [sys.executable, os.path.join(HERE, script)] + list(args)
    r = subprocess.run(cmd)
    if r.returncode != 0:
        sys.exit("stage failed: %s" % script)


def analyse(src_dir, a, out, name, meta):
    os.makedirs(out, exist_ok=True)
    inv, adv, use, ana, mp = [os.path.join(out, n) for n in
                              ("inventory.json", "advisories.json", "usage.json", "analysis.json", "source.json")]
    if meta:
        with open(mp, "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2)
    run("scan_inventory.py", src_dir, "--out", inv, "--name", name, *(["--source-meta", mp] if meta else []))
    fa = ["--out", adv, "--source", a.source]
    if a.alerts:
        fa += ["--alerts", a.alerts]
    slug = a.repo_slug or (meta or {}).get("slug")
    if slug:
        fa += ["--repo", slug]
    if a.prs:
        fa += ["--prs", a.prs]
    if a.use_gh_auth:
        fa.append("--use-gh-auth")
    if a.advisories:
        shutil.copyfile(a.advisories, adv)
    else:
        run("fetch_advisories.py", inv, *fa)
    run("trace_usage.py", inv, adv, "--out", use, "--module-depth", a.module_depth)
    ar = [inv, adv, use, "--out", ana]
    if a.offline:
        ar.append("--offline")
    run("assess_risk.py", *ar)
    run("render_reports.py", ana, "--outdir", out, *(["--no-pdf"] if a.no_pdf else []))
    with open(ana, encoding="utf-8") as fh:
        return json.load(fh)["meta"]["fingerprint"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo")
    ap.add_argument("--out", default="dependabot-impact-output")
    ap.add_argument("--source", default="auto")
    ap.add_argument("--alerts")
    ap.add_argument("--repo-slug")
    ap.add_argument("--prs")
    ap.add_argument("--module-depth", default="4")
    ap.add_argument("--no-pdf", action="store_true", help="Markdown only")
    ap.add_argument("--from", dest="src", default="local", choices=["local", "current", "github", "working-tree"])
    ap.add_argument("--use-gh-auth", action="store_true")
    ap.add_argument("--verify-identical", action="store_true")
    ap.add_argument("--advisories", help="use a pre-fetched advisories.json instead of querying (tests, offline)")
    ap.add_argument("--offline", action="store_true", help="skip registry compatibility lookups")
    a = ap.parse_args()
    import snapshot as sn
    out = os.path.abspath(a.out)
    repo = os.path.abspath(a.repo)
    tmp = tempfile.mkdtemp(prefix="dia-snap-")
    try:
        if a.src == "working-tree":
            name = (a.repo_slug or sn.origin_slug(repo) or os.path.basename(repo)).split("/")[-1]
            analyse(repo, a, out, name, None)
        else:
            modes = ["local", "github"] if a.verify_identical else [a.src]
            fps = {}
            for mode in modes:
                try:
                    if mode in ("local", "current"):
                        d = os.path.join(tmp, mode)
                        meta = sn.snapshot_local(repo, d, current=(mode == "current"))
                        if meta.get("uncommitted_changes"):
                            print("note: uncommitted changes in your working folder are NOT included (analysing "
                                  "committed `%s` only, so results match GitHub)." % meta["branch"])
                        if sn.has_embedded_credentials(sn.git_toplevel(repo)):
                            print("WARNING: your git remote URL contains an embedded access token (stored in plain "
                                  "text in .git/config). This tool never uses it. Please revoke/rotate that token "
                                  "and use a credential manager instead.")
                    else:
                        slug = a.repo_slug or sn.origin_slug(repo)
                        if not slug:
                            sys.exit("error: no GitHub repository found; pass --repo-slug owner/name")
                        d = os.path.join(tmp, "github")
                        meta = sn.snapshot_github(slug, d)
                    name = (meta.get("slug") or os.path.basename(repo)).split("/")[-1]
                    sub = os.path.join(out, mode) if a.verify_identical else out
                    print("\n== %s: %s @ %s (%s)" % (meta["label"], meta["branch"], meta["sha"][:10], meta["sync"]))
                    fps[mode] = (analyse(d, a, sub, name, meta), meta["sha"])
                except RuntimeError as exc:
                    sys.exit("error: %s" % exc)
            if a.verify_identical:
                (f1, s1), (f2, s2) = fps["local"], fps["github"]
                if s1 != s2:
                    print("\nLocal and GitHub are at DIFFERENT commits (%s vs %s): unpushed or unpulled work, so "
                          "results legitimately differ." % (s1[:10], s2[:10]))
                elif f1 == f2:
                    print("\nIDENTICAL: same commit %s and same result fingerprint %s." % (s1[:10], f1))
                else:
                    print("\nSame commit but fingerprints differ (%s vs %s): advisory data changed between the two "
                          "runs; re-run." % (f1, f2))
                    sys.exit(2)
                return
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\nDone. Open: %s" % os.path.join(out, "dependabot-impact-report.md"))
    print("      and : %s" % os.path.join(out, "dependabot-impact-tree.md"))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Run the whole pipeline: inventory -> advisories -> usage -> risk -> reports.

Usage:
  run_analysis.py <repo> [--from local|current|working-tree] [--out DIR] [--source auto|dependabot|ghsa|osv|npm]
                  [--alerts alerts.json] [--repo-slug owner/name] [--prs prs.json] [--module-depth 4]
                  [--offline]

--from local         (recommended; REQUIRED choice, no silent default) default branch of the local clone, exact committed snapshot
--from current       the branch checked out right now (committed state only)
--from working-tree  the folder as it is on disk, uncommitted changes included (not reproducible)
Nothing here uses a GitHub token or login.

Output folder (--out, default ./dependabot-impact-output) receives ONLY two files:
  dependabot-impact-report.md/.pdf
Intermediate JSON is kept in a temporary working folder (path printed), never next to the reports.
Re-render after adding agent notes with:  render_reports.py <working>/analysis.json --notes notes.json --outdir DIR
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
    """Only the report (.md and .pdf) go to `out`. Intermediate JSON stays in a temp
    working folder (outside the project and outside `out`)."""
    os.makedirs(out, exist_ok=True)
    work = tempfile.mkdtemp(prefix="dia-work-")
    print("working data (temporary, not a deliverable): %s" % work)
    inv, adv, use, ana, mp = [os.path.join(work, n) for n in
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
    ap.add_argument("--from", dest="src", default=None, choices=["local", "current", "working-tree"])
    ap.add_argument("--advisories", help="use a pre-fetched advisories.json instead of querying (tests, offline)")
    ap.add_argument("--offline", action="store_true", help="skip registry compatibility lookups")
    a = ap.parse_args()
    if not a.src:
        sys.exit("CHOICE REQUIRED: do not pick for the user. Ask them 'What should I analyze?' with exactly two options: "
                 "(1) Default branch (Recommended) -> --from local, (2) Current branch -> --from current. "
                 "Use the AskUserQuestion tool (or ask in plain text and wait), then re-run with --from. "
                 "Only for an unattended run with no human present use --from local and say so.")
    import snapshot as sn
    out = os.path.abspath(a.out)
    repo = os.path.abspath(a.repo)
    tmp = tempfile.mkdtemp(prefix="dia-snap-")
    try:
        if a.src == "working-tree":
            name = (a.repo_slug or sn.origin_slug(repo) or os.path.basename(repo)).split("/")[-1]
            analyse(repo, a, out, name, None)
        else:
            mode = a.src
            try:
                d = os.path.join(tmp, mode)
                meta = sn.snapshot_local(repo, d, current=(mode == "current"))
                if meta.get("uncommitted_changes"):
                    print("note: uncommitted changes in your working folder are NOT included (analysing "
                          "committed `%s` only)." % meta["branch"])
                if sn.has_embedded_credentials(sn.git_toplevel(repo)):
                    print("WARNING: your git remote URL contains an embedded access token (stored in plain "
                          "text in .git/config). This tool never uses it. Please revoke/rotate that token "
                          "and use a credential manager instead.")
                name = (meta.get("slug") or os.path.basename(repo)).split("/")[-1]
                print("\n== %s: %s @ %s (%s)" % (meta["label"], meta["branch"], meta["sha"][:10], meta["sync"]))
                analyse(d, a, out, name, meta)
            except RuntimeError as exc:
                sys.exit("error: %s" % exc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\nDone. Open: %s" % os.path.join(out, "dependabot-impact-report.md"))


if __name__ == "__main__":
    main()

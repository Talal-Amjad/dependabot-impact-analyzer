#!/usr/bin/env python3
"""Run the whole pipeline: inventory -> advisories -> usage -> risk -> reports.

Usage:
  run_analysis.py <repo> [--out DIR] [--source auto|dependabot|ghsa|osv|npm] [--alerts alerts.json]
                  [--repo-slug owner/name] [--prs prs.json] [--module-depth 4] [--offline]

Writes into DIR (default: ./dependabot-impact-output):
  inventory.json advisories.json usage.json analysis.json
  dependabot-impact-report.md/.pdf  dependabot-impact-tree.md/.pdf (+ .html)
Re-render after adding agent notes with:  render_reports.py DIR/analysis.json --notes notes.json --outdir DIR
"""
import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def run(script, *args):
    cmd = [sys.executable, os.path.join(HERE, script)] + list(args)
    r = subprocess.run(cmd)
    if r.returncode != 0:
        sys.exit("stage failed: %s" % script)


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
    ap.add_argument("--offline", action="store_true", help="skip registry compatibility lookups")
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    inv, adv, use, ana = [os.path.join(out, n) for n in
                          ("inventory.json", "advisories.json", "usage.json", "analysis.json")]
    run("scan_inventory.py", a.repo, "--out", inv)
    fa = ["--out", adv, "--source", a.source]
    if a.alerts:
        fa += ["--alerts", a.alerts]
    if a.repo_slug:
        fa += ["--repo", a.repo_slug]
    if a.prs:
        fa += ["--prs", a.prs]
    run("fetch_advisories.py", inv, *fa)
    run("trace_usage.py", inv, adv, "--out", use, "--module-depth", a.module_depth)
    ar = [inv, adv, use, "--out", ana]
    if a.offline:
        ar.append("--offline")
    run("assess_risk.py", *ar)
    run("render_reports.py", ana, "--outdir", out, *(["--no-pdf"] if a.no_pdf else []))
    print("\nDone. Open: %s" % os.path.join(out, "dependabot-impact-report.md"))
    print("      and : %s" % os.path.join(out, "dependabot-impact-tree.md"))


if __name__ == "__main__":
    main()

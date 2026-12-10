#!/usr/bin/env python3
"""Run the security audit end to end and write ONLY security-audit-report.md and security-audit-report.pdf.

Usage: run_audit.py <repo> [--from local|current|working-tree] [--out DIR] [--no-pdf]

--from local         (recommended; REQUIRED choice, no silent default) default branch of the local clone, exact committed snapshot
--from current       the branch checked out right now (committed state only)
--from working-tree  the folder as it is on disk, uncommitted changes included (not reproducible)
No network access, no GitHub token or login is used. Intermediate JSON goes to a temporary folder.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def run(script, *args):
    r = subprocess.run([sys.executable, os.path.join(HERE, script)] + list(args))
    if r.returncode != 0:
        sys.exit("stage failed: " + script)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo")
    ap.add_argument("--from", dest="src", default=None, choices=["local", "current", "working-tree"])
    ap.add_argument("--out", default="security-audit-output")
    ap.add_argument("--no-pdf", action="store_true")
    a = ap.parse_args()
    if not a.src:
        sys.exit("CHOICE REQUIRED: do not pick for the user. Ask them 'What should I analyze?' with exactly two options: "
                 "(1) Default branch (Recommended) -> --from local, (2) Current branch -> --from current. "
                 "Use the AskUserQuestion tool (or ask in plain text and wait), then re-run with --from. "
                 "Only for an unattended run with no human present use --from local and say so.")
    import snapshot as sn
    repo, out = os.path.abspath(a.repo), os.path.abspath(a.out)
    work = tempfile.mkdtemp(prefix="sec-audit-work-")
    snap = tempfile.mkdtemp(prefix="sec-audit-snap-")
    try:
        meta, src_dir = None, repo
        name = os.path.basename(repo)
        if a.src != "working-tree":
            try:
                meta = sn.snapshot_local(repo, os.path.join(snap, "src"), current=(a.src == "current"))
            except RuntimeError as exc:
                sys.exit("error: %s" % exc)
            src_dir = os.path.join(snap, "src")
            name = (meta.get("slug") or os.path.basename(repo)).split("/")[-1]
            print("== %s: %s @ %s (%s)" % (meta["label"], meta["branch"], meta["sha"][:10], meta["sync"]))
            if meta.get("uncommitted_changes"):
                print("note: uncommitted changes are NOT included (analysing committed `%s` only)." % meta["branch"])
            if sn.has_embedded_credentials(sn.git_toplevel(repo)):
                print("WARNING: your git remote URL contains an embedded access token (plain text in .git/config). "
                      "This tool never uses it. Please revoke/rotate it and use a credential manager.")
        mp = os.path.join(work, "source.json")
        if meta:
            json.dump(meta, open(mp, "w", encoding="utf-8"))
        audit = os.path.join(work, "audit.json")
        run("audit_code.py", src_dir, "--out", audit, "--name", name, *(["--source-meta", mp] if meta else []))
        run("render_audit.py", audit, "--outdir", out, *(["--no-pdf"] if a.no_pdf else []))
    finally:
        shutil.rmtree(snap, ignore_errors=True)
    print("working data (temporary): %s" % work)
    print("\nDone. Open: %s" % os.path.join(out, "security-audit-report.md"))


if __name__ == "__main__":
    main()

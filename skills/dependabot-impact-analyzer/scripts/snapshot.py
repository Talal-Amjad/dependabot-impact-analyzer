#!/usr/bin/env python3
"""Materialise an exact, committed snapshot of a repository's DEFAULT branch.

Why: analysing a snapshot of one commit (instead of a live working folder) makes results reproducible:
the same commit always gives the same report, whether it comes from the local clone or from GitHub.
Uncommitted edits, other branches, ignored files and node_modules cannot change the outcome.

Modes
  local    default branch of the repository on this machine  (RECOMMENDED)
  current  the branch checked out right now (committed state)

Everything is read from the local git repository: no network access, no credentials. A token embedded in a
git remote URL is never used or printed.
"""
import io
import os
import re
import subprocess
import tarfile

DEFAULT_CANDIDATES = ("main", "master", "trunk", "develop")


def git(args, cwd=None, timeout=60):
    r = subprocess.run(["git"] + list(args), cwd=cwd, capture_output=True, timeout=timeout)
    return r.returncode, r.stdout.decode("utf-8", "replace").strip(), r.stderr.decode("utf-8", "replace").strip()


def parse_slug(url):
    """Remote URL -> 'owner/repo' for display only (credentials dropped)."""
    m = re.search(r"github\.com[:/]+([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", (url or "").strip())
    return "%s/%s" % (m.group(1), m.group(2)) if m else None


def git_toplevel(path):
    rc, out, _ = git(["rev-parse", "--show-toplevel"], cwd=path)
    return out if rc == 0 else None


def origin_slug(repo):
    rc, out, _ = git(["remote", "get-url", "origin"], cwd=repo)
    return parse_slug(out) if rc == 0 else None


def has_embedded_credentials(repo):
    """True if the origin URL contains user:password@ (never returns or logs the secret itself)."""
    rc, out, _ = git(["remote", "get-url", "origin"], cwd=repo)
    return rc == 0 and bool(re.match(r"^https?://[^/@\s]+@", out))


def local_default_branch(repo):
    rc, out, _ = git(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"], cwd=repo)
    if rc == 0 and "/" in out:
        name = out.split("/", 1)[1]
        if git(["rev-parse", "--verify", "-q", "refs/heads/" + name], cwd=repo)[0] == 0:
            return name
    for cand in DEFAULT_CANDIDATES:
        if git(["rev-parse", "--verify", "-q", "refs/heads/" + cand], cwd=repo)[0] == 0:
            return cand
    rc, out, _ = git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo)
    return out if rc == 0 and out != "HEAD" else None


def extract_archive(repo_dir, rev, dest):
    """Extract `git archive rev` into dest using Python's tarfile (works on Windows, Linux, macOS)."""
    r = subprocess.run(["git", "archive", "--format=tar", rev], cwd=repo_dir, capture_output=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError("git archive failed: " + r.stderr.decode("utf-8", "replace").strip()[:200])
    os.makedirs(dest, exist_ok=True)
    root = os.path.realpath(dest)
    with tarfile.open(fileobj=io.BytesIO(r.stdout)) as tf:
        for m in tf.getmembers():
            target = os.path.realpath(os.path.join(root, m.name))
            if not (target == root or target.startswith(root + os.sep)):
                continue  # path traversal guard
            if m.isdir():
                os.makedirs(target, exist_ok=True)
            elif m.isreg():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with tf.extractfile(m) as src, open(target, "wb") as out:
                    out.write(src.read().replace(b"\r\n", b"\n") if _texty(m.name) else src.read())
    return dest


def _texty(name):
    return os.path.splitext(name)[1].lower() in {
        ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".py", ".go", ".rs", ".java", ".kt", ".cs", ".php",
        ".rb", ".dart", ".swift", ".toml", ".lock", ".md", ".txt", ".yml", ".yaml", ".xml", ".css", ".scss", ".mod",
        ".sum", ".gradle", ".csproj", ".ini", ".sh", ".vue", ".svelte"} or os.path.basename(name) in {
        "Dockerfile", "Gemfile", "Gemfile.lock", "Makefile", "go.sum", "go.mod"}


def snapshot_local(repo, dest, current=False):
    """current=False: local default branch. current=True: the branch checked out right now (committed state)."""
    top = git_toplevel(repo)
    if not top:
        raise RuntimeError("%s is not inside a git repository" % repo)
    if current:
        rc, branch, _ = git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=top)
        if rc != 0 or branch == "HEAD":
            raise RuntimeError("detached HEAD or no commits: cannot determine the current branch")
    else:
        branch = local_default_branch(top)
    if not branch:
        raise RuntimeError("could not determine the default branch of the local repository")
    _, sha, _ = git(["rev-parse", "refs/heads/" + branch], cwd=top)
    extract_archive(top, sha, dest)
    # how does it compare with what we last saw on GitHub?
    rc, remote_sha, _ = git(["rev-parse", "-q", "--verify", "refs/remotes/origin/" + branch], cwd=top)
    sync = "unknown (no origin/%s tracking branch)" % branch
    if rc == 0:
        if remote_sha == sha:
            sync = "in sync with last fetched origin/%s" % branch
        else:
            _, cnt, _ = git(["rev-list", "--left-right", "--count", "refs/heads/%s...refs/remotes/origin/%s" % (branch, branch)], cwd=top)
            ahead, behind = (cnt.split() + ["?", "?"])[:2]
            sync = "%s commit(s) ahead / %s behind origin/%s (as last fetched)" % (ahead, behind, branch)
    rc, cur, _ = git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=top)
    _, dirty, _ = git(["status", "--porcelain"], cwd=top)
    return {"mode": "current" if current else "local",
            "label": "current local branch" if current else "local default branch", "branch": branch, "sha": sha,
            "slug": origin_slug(top), "sync": sync, "current_branch": cur if rc == 0 else None,
            "uncommitted_changes": bool(dirty), "toplevel": top}

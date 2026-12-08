#!/usr/bin/env python3
"""Stage 2 - find known vulnerabilities for every inventoried package.

Sources (--source):
  auto        Dependabot alerts ONLY if the user opted in (--use-gh-auth or --alerts file), else public sources.
  dependabot  Real Dependabot alerts: --alerts alerts.json (from `gh api`) or fetched live.
  ghsa        GitHub Advisory Database (the database Dependabot itself uses). Works without a token
              (60 requests/hour); results are cached and other public sources are used as fallback.
  osv         https://api.osv.dev (batch).
  npm         npm registry bulk advisory endpoint (npm packages only).

SECURITY: no credential is ever used unless the user explicitly opts in with --use-gh-auth. Even then we only
use the GitHub CLI's own login (`gh auth token`) or the GITHUB_TOKEN the user already exported. Tokens are
never read from git remotes, .env files or config, and never printed.

Usage: fetch_advisories.py inventory.json --out advisories.json [--source auto] [--alerts f.json]
                           [--repo owner/name] [--prs prs.json] [--use-gh-auth]
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (cmp_versions, dump_json, in_ghsa_range, load_json, log, max_version,  # noqa: E402
                    norm_pkg, sev_index, SEVERITIES)

GH_ECO = {"npm": "npm", "pypi": "pip", "go": "go", "cargo": "rust", "composer": "composer",
          "rubygems": "rubygems", "maven": "maven", "nuget": "nuget", "pub": "pub",
          "swift": "swift"}
OSV_ECO = {"npm": "npm", "pypi": "PyPI", "go": "Go", "cargo": "crates.io", "composer": "Packagist",
           "rubygems": "RubyGems", "maven": "Maven", "nuget": "NuGet", "pub": "Pub",
           "swift": "SwiftURL"}
UA = "dependabot-impact-analyzer/1.0"


class RateLimited(Exception):
    pass


def http(url, data=None, headers=None, timeout=40):
    h = {"User-Agent": UA, "Accept": "application/json"}
    h.update(headers or {})
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8")), dict(r.headers)
    except urllib.error.HTTPError as e:
        if e.code in (403, 429) and "api.github.com" in url:
            raise RateLimited("GitHub API returned %s (rate limit). Wait a while and retry (cached results are reused)." % e.code)
        raise


CACHE_DIR = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"),
                         "dependabot-impact-analyzer")
CACHE_TTL = 6 * 3600


def cached_get(url, headers):
    """GET with a small on-disk cache so repeated runs do not burn the 60/hour unauthenticated limit."""
    import hashlib
    key = os.path.join(CACHE_DIR, hashlib.sha1(url.encode()).hexdigest() + ".json")
    try:
        if time.time() - os.path.getmtime(key) < CACHE_TTL:
            c = json.load(open(key, encoding="utf-8"))
            return c["data"], c["headers"]
    except (OSError, ValueError, KeyError):
        pass
    data, hdr = http(url, headers=headers)
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        json.dump({"data": data, "headers": {k: v for k, v in hdr.items() if k.lower() in ("link", "x-ratelimit-remaining")}},
                  open(key, "w", encoding="utf-8"))
    except OSError:
        pass
    return data, hdr


def gh_headers(use_auth=False):
    """Public (anonymous) headers by default. A credential is attached ONLY when use_auth is True, i.e. the
    user explicitly consented. The token comes from the user's own `gh` login or exported GITHUB_TOKEN."""
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if not use_auth:
        return h, False
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not tok and shutil.which("gh"):
        try:
            tok = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True,
                                 timeout=15).stdout.strip() or None
        except Exception:  # noqa: BLE001
            tok = None
    if tok:
        h["Authorization"] = "Bearer " + tok
    return h, bool(tok)


def detect_repo(root):
    try:
        url = subprocess.run(["git", "-C", root, "remote", "get-url", "origin"], capture_output=True,
                             text=True, timeout=10).stdout.strip()
    except Exception:  # noqa: BLE001
        return None
    m = re.search(r"github\.com[:/]+([^/]+)/([^/]+?)(?:\.git)?$", url)
    return "%s/%s" % (m.group(1), m.group(2)) if m else None


# ---------------------------------------------------------------- record helpers
def record(**kw):
    base = {"id": None, "ghsa_id": None, "cve_id": None, "aliases": [], "package": None,
            "ecosystem": None, "installed": None, "severity": "medium", "cvss_score": None,
            "cvss_vector": None, "summary": "", "description": "", "vulnerable_range": None,
            "patched_version": None, "cwes": [], "url": None, "published": None,
            "source": None, "alert_number": None, "alert_state": None, "manifest_path": None,
            "scope": None, "patched_estimated": False}
    base.update(kw)
    return base


def pkg_index(inv):
    """(ecosystem, normalised name) -> [(component, package)]"""
    idx = {}
    for c in inv["components"]:
        for p in c["packages"]:
            idx.setdefault((c["ecosystem"], norm_pkg(p["name"], c["ecosystem"])), []).append((c, p))
    return idx


# ------------------------------------------------------------------------- GHSA
def ghsa_query(inv, headers, cache_dir=None):
    out = []
    by_eco = {}
    for c in inv["components"]:
        for p in c["packages"]:
            by_eco.setdefault(c["ecosystem"], set()).add((p["name"], p["version"]))
    calls = 0
    for eco, items in by_eco.items():
        if eco not in GH_ECO:
            continue
        items = sorted(items)
        names_seen = {}
        for i in range(0, len(items), 80):
            chunk = items[i:i + 80]
            affects = ",".join("%s@%s" % (n, v) for n, v in chunk)
            url = "https://api.github.com/advisories?" + urllib.parse.urlencode(
                {"ecosystem": GH_ECO[eco], "affects": affects, "per_page": 100, "type": "reviewed"})
            while url:
                data, hdr = cached_get(url, headers)
                calls += 1
                remaining = hdr.get("x-ratelimit-remaining") or hdr.get("X-RateLimit-Remaining")
                for adv in data:
                    out.append((eco, adv))
                nxt = re.search(r'<([^>]+)>;\s*rel="next"', hdr.get("Link") or hdr.get("link") or "")
                url = nxt.group(1) if nxt else None
                if remaining is not None and int(remaining) < 2 and url:
                    raise RateLimited("GitHub rate limit nearly exhausted; retry later (cached results are reused).")
                time.sleep(0.15)
    log("  GHSA: %d API calls, %d candidate advisories" % (calls, len(out)))
    return out


def from_ghsa(inv, candidates):
    idx = pkg_index(inv)
    recs = []
    seen = set()
    for eco, adv in candidates:
        if adv.get("withdrawn_at"):
            continue
        for v in adv.get("vulnerabilities") or []:
            pk = v.get("package") or {}
            key = (eco, norm_pkg(pk.get("name", ""), eco))
            for comp, p in idx.get(key, []):
                if not in_ghsa_range(p["version"], v.get("vulnerable_version_range")):
                    continue
                dedupe = (adv["ghsa_id"], comp["id"], p["name"], p["version"])
                if dedupe in seen:
                    continue
                seen.add(dedupe)
                cv = adv.get("cvss") or {}
                fp = v.get("first_patched_version")
                if isinstance(fp, dict):
                    fp = fp.get("identifier")
                recs.append(record(
                    id=adv["ghsa_id"], ghsa_id=adv["ghsa_id"], cve_id=adv.get("cve_id"),
                    package=p["name"], ecosystem=eco, installed=p["version"], component=comp["id"],
                    severity=(adv.get("severity") or "medium").lower(), cvss_score=cv.get("score"),
                    cvss_vector=cv.get("vector_string"), summary=adv.get("summary", ""),
                    description=adv.get("description", ""), vulnerable_range=v.get("vulnerable_version_range"),
                    patched_version=fp, cwes=[c.get("cwe_id") for c in adv.get("cwes") or []],
                    url=adv.get("html_url"), published=adv.get("published_at"), source="ghsa"))
    return recs


# ------------------------------------------------------------------ Dependabot
def load_alerts(alerts_path, repo, headers, have_token):
    if alerts_path:
        data = load_json(alerts_path)
        if isinstance(data, dict):
            data = data.get("alerts") or [data]
        # `gh api --paginate` may emit several concatenated arrays -> handled by load_json failure
        if data is None:
            txt = open(alerts_path, encoding="utf-8").read()
            data = []
            for chunk in re.findall(r"\[.*?\](?=\s*\[|\s*$)", txt, re.S):
                data += json.loads(chunk)
        return data
    if not repo:
        raise RuntimeError("no GitHub repo detected")
    if not have_token:
        raise RuntimeError("Dependabot alerts need your GitHub login; re-run with --use-gh-auth (opt-in)")
    if shutil.which("gh"):
        r = subprocess.run(["gh", "api", "--paginate", "-X", "GET",
                            "repos/%s/dependabot/alerts?state=open&per_page=100" % repo],
                           capture_output=True, text=True, timeout=120)
        if r.returncode == 0 and r.stdout.strip():
            txt = r.stdout.strip()
            try:
                return json.loads(txt)
            except ValueError:
                out = []
                for chunk in re.findall(r"\[.*?\](?=\s*\[|\s*$)", txt, re.S):
                    out += json.loads(chunk)
                return out
        log("  gh api failed: %s" % (r.stderr.strip()[:200]))
    if have_token:
        out, url = [], "https://api.github.com/repos/%s/dependabot/alerts?state=open&per_page=100" % repo
        while url:
            data, hdr = http(url, headers=headers)
            out += data
            nxt = re.search(r'<([^>]+)>;\s*rel="next"', hdr.get("Link") or hdr.get("link") or "")
            url = nxt.group(1) if nxt else None
        return out
    raise RuntimeError("Dependabot alerts need `gh auth login` with security_events access")


def from_alerts(inv, alerts):
    recs = []
    idx = pkg_index(inv)
    for al in alerts:
        if al.get("state") not in (None, "open"):
            continue
        dep = al.get("dependency") or {}
        pk = dep.get("package") or {}
        eco = {"pip": "pypi", "rust": "cargo", "npm": "npm"}.get(pk.get("ecosystem"), pk.get("ecosystem"))
        adv = al.get("security_advisory") or {}
        sv = al.get("security_vulnerability") or {}
        mpath = dep.get("manifest_path") or ""
        mdir = os.path.dirname(mpath) or "."
        matches = [(c, p) for c, p in idx.get((eco, norm_pkg(pk.get("name", ""), eco)), [])]
        pref = [m for m in matches if m[0]["dir"] == mdir] or matches
        fp = (sv.get("first_patched_version") or {}).get("identifier")
        ids = {i.get("type"): i.get("value") for i in adv.get("identifiers") or []}
        if not pref:
            pref = [({"id": "%s@%s" % (eco, mdir)}, {"name": pk.get("name"), "version": None})]
        for comp, p in pref:
            recs.append(record(
                id=adv.get("ghsa_id") or ids.get("GHSA"), ghsa_id=adv.get("ghsa_id"),
                cve_id=adv.get("cve_id") or ids.get("CVE"), package=pk.get("name"), ecosystem=eco,
                installed=p.get("version"), component=comp["id"],
                severity=(sv.get("severity") or adv.get("severity") or "medium").lower(),
                cvss_score=(adv.get("cvss") or {}).get("score"),
                cvss_vector=(adv.get("cvss") or {}).get("vector_string"), summary=adv.get("summary", ""),
                description=adv.get("description", ""), vulnerable_range=sv.get("vulnerable_version_range"),
                patched_version=fp, cwes=[c.get("cwe_id") for c in adv.get("cwes") or []],
                url="https://github.com/advisories/%s" % adv.get("ghsa_id") if adv.get("ghsa_id") else al.get("html_url"),
                published=adv.get("published_at"), source="dependabot", alert_number=al.get("number"),
                alert_state=al.get("state"), manifest_path=mpath, scope=dep.get("scope"),
                alert_url=al.get("html_url")))
    return recs


# --------------------------------------------------------------------------- OSV
def _cvss3_score(vector):
    m = dict(p.split(":") for p in vector.split("/")[1:] if ":" in p)
    try:
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        scope_changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if scope_changed else .62, "H": .5 if scope_changed else .27}[m["PR"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        c, i, a = [{"H": .56, "L": .22, "N": 0}[m[k]] for k in ("C", "I", "A")]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    imp = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if scope_changed else 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    if imp <= 0:
        return 0.0
    raw = min(1.08 * (imp + expl), 10) if scope_changed else min(imp + expl, 10)
    return round(-(-raw * 10 // 1) / 10, 1)


def _sev_from_score(score):
    if score is None:
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def osv_query(inv):
    queries, meta = [], []
    for c in inv["components"]:
        eco = OSV_ECO.get(c["ecosystem"])
        if not eco:
            continue
        for p in c["packages"]:
            queries.append({"package": {"name": p["name"], "ecosystem": eco}, "version": p["version"]})
            meta.append((c, p))
    recs, ids = [], {}
    for i in range(0, len(queries), 500):
        data, _ = http("https://api.osv.dev/v1/querybatch", data={"queries": queries[i:i + 500]}, timeout=90)
        for (c, p), res in zip(meta[i:i + 500], data.get("results", [])):
            for v in res.get("vulns", []) or []:
                ids.setdefault(v["id"], []).append((c, p))
    for vid, hits in ids.items():
        d, _ = http("https://api.osv.dev/v1/vulns/" + urllib.parse.quote(vid))
        score, vec = None, None
        for s in d.get("severity", []) or []:
            if s.get("type", "").startswith("CVSS_V3"):
                vec = s.get("score")
                score = _cvss3_score(vec)
        sev = (d.get("database_specific") or {}).get("severity")
        sev = {"MODERATE": "medium"}.get((sev or "").upper(), (sev or "").lower()) or _sev_from_score(score) or "medium"
        aliases = d.get("aliases", [])
        ghsa = vid if vid.startswith("GHSA") else next((a for a in aliases if a.startswith("GHSA")), None)
        cve = vid if vid.startswith("CVE") else next((a for a in aliases if a.startswith("CVE")), None)
        for c, p in hits:
            fixed = []
            for af in d.get("affected", []):
                if norm_pkg(af.get("package", {}).get("name", ""), c["ecosystem"]) != norm_pkg(p["name"], c["ecosystem"]):
                    continue
                for r in af.get("ranges", []):
                    for ev in r.get("events", []):
                        if "fixed" in ev:
                            fixed.append(ev["fixed"])
            higher = [f for f in fixed if cmp_versions(f, p["version"]) > 0]
            patched = min(higher, key=lambda v: _k(v)) if higher else None
            recs.append(record(id=ghsa or vid, ghsa_id=ghsa, cve_id=cve, aliases=aliases, package=p["name"],
                               ecosystem=c["ecosystem"], installed=p["version"], component=c["id"],
                               severity=sev, cvss_score=score, cvss_vector=vec,
                               summary=d.get("summary", ""), description=d.get("details", ""),
                               patched_version=patched, url="https://osv.dev/vulnerability/" + vid,
                               published=d.get("published"), source="osv",
                               cwes=(d.get("database_specific") or {}).get("cwe_ids", [])))
    return recs


def _k(v):
    from common import vkey
    return vkey(v)


# --------------------------------------------------------------------------- npm
def npm_bulk(inv):
    payload, meta = {}, {}
    for c in inv["components"]:
        if c["ecosystem"] != "npm":
            continue
        for p in c["packages"]:
            payload.setdefault(p["name"], set()).add(p["version"])
            meta.setdefault(p["name"], []).append((c, p))
    if not payload:
        return []
    data, _ = http("https://registry.npmjs.org/-/npm/v1/security/advisories/bulk",
                   data={k: sorted(v) for k, v in payload.items()}, timeout=90)
    recs = []
    for name, advs in data.items():
        for adv in advs:
            ghsa = None
            m = re.search(r"(GHSA-[\w-]+)", adv.get("url", ""))
            if m:
                ghsa = m.group(1)
            for c, p in meta.get(name, []):
                # the registry already matched this exact version; no local range check needed
                fixed = _fixed_from_range(adv.get("vulnerable_versions"))
                score = (adv.get("cvss") or {}).get("score")
                recs.append(record(
                    id=ghsa or str(adv.get("id")), ghsa_id=ghsa, package=name, ecosystem="npm",
                    installed=p["version"], component=c["id"],
                    severity={"moderate": "medium"}.get(adv.get("severity"), adv.get("severity") or "medium"),
                    cvss_score=score, cvss_vector=(adv.get("cvss") or {}).get("vectorString"),
                    summary=adv.get("title", ""), vulnerable_range=adv.get("vulnerable_versions"),
                    patched_version=fixed, patched_estimated=bool(fixed), url=adv.get("url"),
                    cwes=adv.get("cwe") or [], source="npm"))
    return recs


def _fixed_from_range(r):
    m = re.findall(r"<\s*=?\s*([0-9][^\s|]*)", r or "")
    strict = re.findall(r"<\s*([0-9][^\s|]*)", r or "")
    return max_version(strict) if strict else (max_version(m) if m else None)


# -------------------------------------------------------------------------- PyPI
def pypi_json(inv):
    """PyPI's own per-release vulnerability data (no CVSS: severity is estimated as 'medium')."""
    recs = []
    for c in inv["components"]:
        if c["ecosystem"] != "pypi":
            continue
        for p in c["packages"]:
            try:
                d, _ = http("https://pypi.org/pypi/%s/%s/json" % (urllib.parse.quote(p["name"]), p["version"]),
                            timeout=25)
            except Exception:  # noqa: BLE001
                continue
            for v in d.get("vulnerabilities") or []:
                aliases = v.get("aliases") or []
                ghsa = next((x for x in [v.get("id")] + aliases if str(x).startswith("GHSA")), None)
                cve = next((x for x in [v.get("id")] + aliases if str(x).startswith("CVE")), None)
                fixed = [f for f in v.get("fixed_in") or [] if cmp_versions(f, p["version"]) > 0]
                recs.append(record(
                    id=ghsa or v.get("id"), ghsa_id=ghsa, cve_id=cve, aliases=aliases, package=p["name"],
                    ecosystem="pypi", installed=p["version"], component=c["id"], severity="medium",
                    summary=v.get("summary") or (v.get("details") or "")[:120], description=v.get("details", ""),
                    patched_version=min(fixed, key=_k) if fixed else None, url=v.get("link"),
                    source="pypi", severity_estimated=True))
    return recs


def sub_inventory(inv, eco):
    return dict(inv, components=[c for c in inv["components"] if c["ecosystem"] == eco])


# -------------------------------------------------------------- Dependabot PRs
def load_prs(path_or_none, repo, use_auth=False):
    data = None
    if path_or_none:
        data = load_json(path_or_none)
    elif use_auth and repo and shutil.which("gh"):
        r = subprocess.run(["gh", "pr", "list", "--repo", repo, "--author", "app/dependabot", "--state",
                            "open", "--limit", "100", "--json", "number,title,url,body,headRefName"],
                           capture_output=True, text=True, timeout=60)
        if r.returncode == 0:
            data = json.loads(r.stdout or "[]")
    return data or []


def attach_prs(recs, prs):
    for pr in prs:
        title = pr.get("title", "")
        body = pr.get("body", "") or ""
        pairs = re.findall(r"[Bb]ump\s+(\S+)\s+from\s+(\S+)\s+to\s+(\S+)", title)
        pairs += re.findall(r"[Uu]pdates?\s+`([^`]+)`\s+from\s+(\S+)\s+to\s+(\S+)", body)
        for name, old, new in pairs:
            for r in recs:
                if norm_pkg(r["package"], r["ecosystem"]) == norm_pkg(name, r["ecosystem"]):
                    r.setdefault("dependabot_prs", []).append(
                        {"number": pr.get("number"), "url": pr.get("url"), "title": title,
                         "from": old.strip("."), "to": new.strip(".")})
    return recs


# -------------------------------------------------------------------------- main
def per_ecosystem(inv, headers, warnings):
    """GHSA first; on failure (e.g. rate limit) fall back per ecosystem: OSV, then registry-native sources."""
    recs, used = [], []
    for eco in sorted({c["ecosystem"] for c in inv["components"]}):
        sub = sub_inventory(inv, eco)
        chain = [("ghsa", lambda s=sub: from_ghsa(s, ghsa_query(s, headers))),
                 ("osv", lambda s=sub: osv_query(s))]
        if eco == "npm":
            chain.append(("npm", lambda s=sub: npm_bulk(s)))
        if eco == "pypi":
            chain.append(("pypi", lambda s=sub: pypi_json(s)))
        for name, fn in chain:
            try:
                log("source for %s: %s" % (eco, name))
                recs += fn()
                used.append("%s:%s" % (eco, name))
                break
            except Exception as exc:  # noqa: BLE001
                warnings.append("%s source for %s unavailable: %s" % (name, eco, exc))
                log("  " + warnings[-1])
        else:
            warnings.append("No advisory source worked for %s packages: they were NOT checked." % eco)
    if not used:
        sys.exit("error: no advisory source worked: " + "; ".join(warnings))
    if any(u.endswith(":pypi") for u in used):
        warnings.append("PyPI fallback has no severity data: severities are estimated as 'medium'. "
                        "Opt in to --use-gh-auth for accurate severities.")
    return recs, ",".join(used)


def finalize(recs):
    for r in recs:
        if r["cvss_score"] is not None and r["severity"] not in SEVERITIES:
            r["severity"] = _sev_from_score(r["cvss_score"]) or "medium"
        r["severity"] = {"moderate": "medium"}.get(r["severity"], r["severity"])
    recs.sort(key=lambda r: (-sev_index(r["severity"]), -(r["cvss_score"] or 0), r["package"] or "",
                             str(r.get("id") or ""), str(r.get("installed") or r.get("installed_version") or "")))
    return recs


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inventory")
    ap.add_argument("--out", default="advisories.json")
    ap.add_argument("--source", default="auto", choices=["auto", "dependabot", "ghsa", "osv", "npm"])
    ap.add_argument("--alerts", help="Dependabot alerts JSON from: gh api --paginate repos/O/R/dependabot/alerts")
    ap.add_argument("--repo", help="owner/name (default: detected from git remote)")
    ap.add_argument("--prs", help="Dependabot PR list JSON (gh pr list --json number,title,url,body)")
    ap.add_argument("--use-gh-auth", action="store_true",
                    help="OPT-IN: use the user's own GitHub login (gh CLI / exported GITHUB_TOKEN) for Dependabot alerts")
    a = ap.parse_args()
    inv = load_json(a.inventory)
    if not inv:
        sys.exit("error: cannot read inventory %s" % a.inventory)
    repo = a.repo or detect_repo(inv["repo"])
    headers, have_token = gh_headers(a.use_gh_auth)
    recs, used, warnings = [], None, []

    def try_dependabot():
        alerts = load_alerts(a.alerts, repo, headers, have_token)
        return from_alerts(inv, alerts)

    order = {"auto": ["dependabot", "ghsa"], "dependabot": ["dependabot"], "ghsa": ["ghsa"],
             "osv": ["osv"], "npm": ["npm"]}[a.source]
    if a.source == "auto" and not (a.alerts or have_token):
        order.remove("dependabot")
    for src in order:
        try:
            log("source: %s" % src)
            if src == "dependabot":
                recs = try_dependabot()
            elif src == "ghsa" and a.source == "auto":
                recs, used = per_ecosystem(inv, headers, warnings)
                break
            elif src == "ghsa":
                recs = from_ghsa(inv, ghsa_query(inv, headers))
            elif src == "osv":
                recs = osv_query(inv)
            else:
                recs = npm_bulk(inv)
            used = src
            break
        except Exception as exc:  # noqa: BLE001
            msg = "%s unavailable: %s" % (src, exc)
            log("  " + msg)
            warnings.append(msg)
    if not used:
        sys.exit("error: no advisory source worked: " + "; ".join(warnings))
    partial = []
    if used == "npm":
        partial.append("npm bulk endpoint covers npm packages only; other ecosystems were not checked.")
    recs = finalize(attach_prs(recs, load_prs(a.prs, repo, a.use_gh_auth)))
    out = {"source": used, "repo_slug": repo, "authenticated": have_token, "warnings": warnings + partial,
           "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "advisories": recs}
    dump_json(out, a.out)
    log("%d advisories (source=%s) -> %s" % (len(recs), used, a.out))


if __name__ == "__main__":
    main()

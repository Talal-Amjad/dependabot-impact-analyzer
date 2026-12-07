# Output formats

## Files written by `run_analysis.py`

| File | Purpose |
|---|---|
| `inventory.json` | every component (manifest + lockfile), packages, direct/dev flags, dependency paths |
| `advisories.json` | normalised advisories (source, severity, CVSS, ranges, patched versions, Dependabot PR links) |
| `usage.json` | per vulnerable package: files, modules, config refs, tests, blast radius; test commands per component |
| `analysis.json` | findings with risk, breaking assessment, fix strategy and test plan (the single source for rendering) |
| `dependabot-impact-report.md` / `.pdf` / `.html` | **report format** (PDF is landscape A4, print-ready) |
| `dependabot-impact-tree.md` / `.pdf` / `.html` | **tree format** |

## Report format (sections)

1. Executive summary: counts by risk and by breaking-change likelihood, findings table, suggested merge order.
2. Regression testing scope: every module to retest (priority, triggering packages, existing tests, gaps, manual checks), per component.
3. Per vulnerability: metadata table, advisories, why this rating, fix commands, breaking-change assessment,
   affected modules table, test checklist.
4. Coverage and limits: what was scanned, degraded sources, heuristics used.

## Tree format

```
<repo>  (2 components with findings · 9 vulnerable packages)
├── apps/web [npm]
│   ├── 🔴 CRITICAL next  16.4.0 → 16.4.5   ⚡unlikely
│   │   ├── Advisories
│   │   ├── Why
│   │   ├── Fix
│   │   ├── Affected modules [app-wide]
│   │   ├── Test
│   │   └── Breaking-change signals
```

Tree B inverts it: module → vulnerable packages touching it → tests covering it. Use it to decide which
areas of the product to regression-test.

## notes.json (agent judgement merged by `render_reports.py --notes`)

Keys may be `"<component_id>::<package>@<version>"`, `"<component_id>::<package>"`, `"<package>@<version>"`
or just `"<package>"`. Every field is optional.

```json
{
  "next": {
    "changelog": "16.4.1-16.4.5 are security/bugfix releases; no API changes listed.",
    "breaking_level": "low",
    "breaking_reasons": ["Release notes list no removed APIs"],
    "api_usage_findings": ["src/proxy.ts:12 - uses NextResponse.rewrite (unchanged)"],
    "extra_tests": ["Log in, refresh token, log out through the proxy"],
    "risk": "critical",
    "risk_reason": "Public image optimisation endpoint is enabled in next.config.ts"
  }
}
```

`breaking_level` is `low | medium | high`. Overrides are labelled "Agent review" in the output so readers can
tell computed signals from reviewed ones.

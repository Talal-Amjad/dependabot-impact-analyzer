# Risk rubric

Two independent ratings are produced per vulnerable package (per installed version).

## 1. Project risk: Critical / High / Medium / Low

Start from the **highest advisory severity** (GitHub Advisory DB / Dependabot; CVSS bands: ≥9.0 critical,
7.0-8.9 high, 4.0-6.9 medium, <4.0 low), then adjust for exposure:

| Condition | Adjustment |
|---|---|
| Dev / build-time dependency only (not shipped) | -1 level |
| Referenced only from test code and no config/scripts | -1 level |
| Runtime package, no import found | none (reachability unproven, so not lowered) |
| Agent review finds an exposed, reachable vulnerable code path | set `risk` in notes.json with a reason |

Floor is Low. Never go below the evidence: an unproven "not reachable" is not a downgrade.

## 2. Breaking-change likelihood: Unlikely / Possible / Likely (or Unknown)

Points are summed, then mapped: 0-1 → low (Unlikely), 2-3 → medium (Possible), ≥4 → high (Likely).

| Signal | Points |
|---|---:|
| Major version jump (or minor jump on a 0.x package) | +3 |
| Minor bump | +1 |
| Patch bump | 0 |
| Fix needs a newer runtime than the project allows (`engines.node`, `requires-python`) | +3 |
| Peer dependency of the fix not satisfied by what is installed | +2 |
| Fix needs a parent upgrade or an override (transitive, parent pins old range) | +2 |
| Fix version deprecated / yanked on the registry | +1 / +2 |
| Direct runtime package used broadly (app-wide / broad blast radius) | +1 |
| Transitive and parents' ranges already allow the fix (lockfile-only change) | -1 (min 0) |

`Unknown` is used only when no patched version exists.

These are **semver-based signals**, not proof. A patch release can still break you and a major can be harmless
for the APIs you use. That is why step 4 of the workflow (changelog + code grep) can override the level.

## Blast radius

| Value | Meaning |
|---|---|
| `app-wide` | framework package with usage, or ≥40% of source files use it |
| `broad` | ≥10 source files or ≥4 modules |
| `localized` | fewer files / modules than that |
| `none-found` | no import or config reference found (look for indirect use) |

## Fix strategies

| Kind | Meaning |
|---|---|
| `lockfile-refresh` | declared range already allows the fix; only the lockfile changes |
| `manifest-bump` | manifest range/pin excludes the fix; manifest must change |
| `parent-upgrade` | a parent pins the vulnerable range; upgrade parent or use overrides/resolutions |
| `no-fix` | no patched release yet; mitigate or accept with a tracking issue |

# Dependabot Impact Analyzer

An [Agent Skill](https://agentskills.io) for Claude (Claude Code, Claude.ai, and any agent that supports
`SKILL.md`) that answers the question Dependabot leaves open:

> Dependabot opened a PR to fix a vulnerability. **What exactly is vulnerable, which modules does the fix touch,
> what must we test before production, how risky is it (Critical / High / Medium / Low), and will it break anything?**

The skill explores the whole code base, finds each vulnerable dependency, traces where it is used, and produces
**two deliverables**:

| Report format | Tree format |
|---|---|
| `dependabot-impact-report.md` **and `.pdf`** - executive summary, **regression-testing scope (which product features and modules to retest, e.g. "Authentication: Login / SSO", "User management", with concrete test scenarios and test gaps)**, per-vulnerability details, fix commands, breaking-change assessment | `dependabot-impact-tree.md` **and `.pdf`** - component → vulnerability → modules → tests, plus an inverted module → vulnerabilities view |

Both come as Markdown and PDF. See real output in [`examples/`](examples/): [report (PDF)](examples/demo-report.pdf), [tree (PDF)](examples/demo-tree.pdf), [report (md)](examples/demo-report.md), [tree (md)](examples/demo-tree.md).

PDFs are always produced: with Chrome, Edge or Chromium (already on most PCs) or WeasyPrint you get the full-quality layout; otherwise a built-in pure-Python writer creates a simpler PDF with no installs.

## What you get for every vulnerable package

- Advisory details: GHSA/CVE, severity, CVSS, CWE, affected range, patched version, link to the advisory
- Dependency path (direct vs transitive, runtime vs dev) and the matching Dependabot PR when available
- **Affected modules**: the files and directories that import it (or the direct dependency that pulls it in), consolidated into one regression-testing table with priority, existing tests and test gaps
- **What to test**: related test files, project test commands, and package-specific manual checks
- **Project risk**: Critical / High / Medium / Low (advisory severity adjusted for real exposure)
- **Breaking change?** Unlikely / Possible / Likely, from semver distance, engine/peer compatibility,
  parent-pin conflicts and deprecation, then refined by Claude reading the changelog and your code
- Fix strategy and commands (lockfile refresh, manifest bump, parent upgrade or override)
- A suggested merge order: quick low-risk wins first

## Works for any language

npm / yarn / pnpm, Python (uv, Poetry, pip, Pipenv), Go, Rust, Java/Kotlin (Maven, Gradle), .NET, PHP, Ruby,
Dart/Flutter and Swift. Monorepos with several manifests are handled. Details:
[ecosystems.md](skills/dependabot-impact-analyzer/references/ecosystems.md).

## Install

**Claude Code (plugin marketplace)**
```
/plugin marketplace add Talal-Amjad/dependabot-impact-analyzer
/plugin install dependabot-impact-analyzer@talal-amjad-skills
```

**Claude Code (manual)**
```bash
git clone https://github.com/Talal-Amjad/dependabot-impact-analyzer.git
cp -r dependabot-impact-analyzer/skills/dependabot-impact-analyzer ~/.claude/skills/        # all projects
# or: cp -r ... <your-project>/.claude/skills/                                               # one project
```

**Claude.ai / Claude Desktop**: zip the folder `skills/dependabot-impact-analyzer` and upload it under
*Settings → Capabilities → Skills* (availability depends on your plan/organisation).

**Other agents**: copy `skills/dependabot-impact-analyzer` to wherever your agent loads skills from.

## Use

**One-command way (Claude Code):** type `/vulnerability-report` (or `/vulnerability-report path/to/project`). It asks one quick question, with three options: **1. Local default branch (recommended)**, **2. Current branch**, **3. GitHub repo (needs your `gh` login, less recommended for security)**, then delivers the report and tree as Markdown and PDF. If your Claude Code shows plugin commands with a prefix, use `/dependabot-impact-analyzer:vulnerability-report`.

**Or just ask:**

- "Analyze the Dependabot vulnerabilities in this repo and tell me what to test before I merge."
- "Dependabot opened PR #42, what will it affect and is it a breaking change?"
- "Give me the vulnerability impact report and tree for `./my-project`."

### Security: credentials are never used without your consent

- Options 1 and 2 use **no token or login**. Advisories come from public data (GitHub Advisory Database, OSV, npm, PyPI), the same data Dependabot uses.
- Real Dependabot alerts need your own GitHub login. They are fetched **only** if you choose option 3 (`--use-gh-auth`), using your own `gh auth login` session.
- The skill never reads tokens from your git remote, `.env` files or config, and never prints one. If your remote URL embeds a token, you get a warning to revoke it.

### Local vs GitHub gives identical results

Both options analyze an exact committed snapshot of the default branch, so the same commit gives the same report content (header shows `branch @ commit` and a result fingerprint). Check it yourself with `--verify-identical`. Uncommitted edits are excluded; if local is ahead of GitHub (unpushed commits) the commits differ and the report says so.

### Run the scripts directly (no AI needed for the data part)

```bash
python skills/dependabot-impact-analyzer/scripts/run_analysis.py /path/to/repo --from local --out ./impact-output
```

Stages: `scan_inventory.py` → `fetch_advisories.py` → `trace_usage.py` → `assess_risk.py` → `render_reports.py`.

## Customising feature names

Features are inferred from file paths using [`assets/feature-areas.json`](skills/dependabot-impact-analyzer/assets/feature-areas.json). Add your own keywords and test scenarios (for example `payments`, `checkout`, `sso`) so the report speaks your product's language.

## How it works

1. **Inventory**: parse every manifest and lockfile, build the dependency graph, flag direct/dev.
2. **Advisories**: Dependabot alerts (if available) → GitHub Advisory DB → OSV → npm audit endpoint.
3. **Usage tracing**: static import/config search, module mapping, test mapping (imports and name affinity).
4. **Risk**: registry metadata (engines, peers, deprecation, Python requirement), semver distance, scoring per
   [risk-rubric.md](skills/dependabot-impact-analyzer/references/risk-rubric.md).
5. **Review by Claude**: changelogs and code checked for risky upgrades, recorded as notes and merged into the output.

## Privacy and safety

Only package names and versions are sent to GitHub, OSV and package registries. Source code never leaves your
machine. The skill is read-only with respect to your repository: it writes output to a folder you choose and never
runs installs, upgrades or tests unless you ask.

## Limitations

- Static tracing cannot see dynamic imports or runtime plugin loading; module/test mapping is heuristic.
- Breaking-change levels are signals, not guarantees: always read the changelog for major bumps.
- Docker images and GitHub Actions are inventoried but not CVE-scanned; Maven/Gradle only resolves literal versions.

## Contributing / License

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under the [MIT License](LICENSE).

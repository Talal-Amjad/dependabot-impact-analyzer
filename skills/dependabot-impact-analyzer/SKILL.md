---
name: dependabot-impact-analyzer
description: Produces a dependency vulnerability report for a code repository: finds vulnerable packages (Dependabot alerts and PRs, GitHub advisories, CVEs, GHSA), explains each one, shows which product features and modules the fix affects, what to regression-test, the Critical/High/Medium/Low risk, and whether upgrading is likely to be a breaking change. Delivers a report and a tree view, as Markdown and PDF. Works for any language (npm, Python, Go, Rust, Java, .NET, PHP, Ruby, Dart, Swift). Use when the user asks for a vulnerability report, security report, vulnerable dependencies or packages, Dependabot issues, npm audit or pip audit results, or what a security upgrade will break or affect before merging to production.
license: MIT
compatibility: Needs Python 3.10+ (standard library only) and network access to api.github.com and package registries. Optional and opt-in only - your own GitHub login (gh CLI) for real Dependabot alerts.
metadata:
  author: Talal-Amjad
  version: "1.2.0"
---

# Dependabot Impact Analyzer

Turns "Dependabot opened a PR" into an answer to: **what is vulnerable, what will the fix touch, what must we
test, how risky is it, and will it break anything?**

Deterministic work (inventory, advisory lookup, code tracing, scoring, rendering) is done by the bundled
scripts. Your job is the part scripts cannot do: verify the evidence, read changelogs for risky upgrades, and
add judgement through a notes file.

## Invocation

Triggered by the user asking for a vulnerability / security / Dependabot report, or explicitly by the plugin
command `/vulnerability-report [path]`.

### Ask these two questions first (use the question tool when available)

**Question 1 - What should be analyzed?** (always ask, even when the request is vague)
1. **Local machine - default branch (Recommended)**: the committed default branch of the local clone
   (`--from local`). Fast, works offline for the code part, includes commits not yet pushed.
2. **GitHub - default branch**: a fresh clone of the repository's default branch on GitHub (`--from github`).

Both analyse an exact commit snapshot (uncommitted edits, other branches and ignored files are excluded), so
**the same commit always gives identical report content**; the report header shows `branch @ commit` and a
result fingerprint. If the user wants proof, run with `--verify-identical` (runs both and compares).
If the folder is not a git repo, or the user explicitly wants uncommitted work, use `--from working-tree` and
say that this result is not reproducible.

**Question 2 - Use your GitHub login for real Dependabot alerts?** Default **No**. Ask it as a short yes/no
question and explain that "No" uses public advisory data (GitHub Advisory Database, OSV, npm, PyPI) which
matches Dependabot's data. Only on an explicit "Yes" pass `--use-gh-auth`.

### Credential rules (non-negotiable)

- **Never use a credential the user has not approved in this conversation.** No token is used by default.
- **Never extract, read, copy or reuse a token** from a git remote URL, `.git/config`, `.env` files, shell
  history, config or credential-helper files, or environment variables on your own initiative, and never put one
  into `GITHUB_TOKEN`/`GH_TOKEN` yourself. Do not print a token, ever.
- `--use-gh-auth` uses only the user's own `gh auth login` session (or a `GITHUB_TOKEN` they exported
  themselves), and only after they said yes to Question 2.
- If you notice a token inside a remote URL (the scripts print a warning), tell the user it is stored in plain
  text, recommend revoking/rotating it and using a credential manager, and carry on without using it.
- A private repo that cannot be cloned is reported as an error; ask the user to sign in via their own git setup.
  Do not work around it.

## Deliverables (always both, each as Markdown and PDF)

Every run writes `.md`, `.pdf` and a print-ready `.html` copy of each file below. Deliver the **PDFs and the
Markdown** to the user. PDF export uses Chrome/Edge/Chromium (headless), WeasyPrint or wkhtmltopdf when installed, and otherwise a
built-in pure-Python writer, so a PDF is **always** produced (the browser version has the nicer layout). If the
PDFs are missing from the output folder, run `python scripts/render_pdf.py <output-dir>/*.md` before delivering;
never deliver Markdown only.

1. `dependabot-impact-report.md` - narrative report: executive summary, **regression testing scope (modules to retest)**, per-vulnerability detail, test checklist.
2. `dependabot-impact-tree.md` - tree views: component → vulnerability → modules/tests, and module → vulnerabilities.

Format details: [references/output-formats.md](references/output-formats.md).

## Workflow

Copy this checklist and tick it off:

```
- [ ] 1. Locate the repository and any extra inputs (alerts JSON, PR list)
- [ ] 2. Run the pipeline
- [ ] 3. Sanity-check the evidence
- [ ] 4. Review risky upgrades (changelogs + code) and write notes.json
- [ ] 5. Re-render, then deliver both files with a short summary
```

### 1. Locate inputs
- The target is the repo root the user names (default: current working directory). It may be a monorepo; the
  scanner finds every manifest/lockfile recursively and skips `node_modules`, `.venv`, build output, etc.
- Check project docs (`CLAUDE.md`, `README`, `CONTRIBUTING`) for the project's **own test commands** and
  mention them in the test plan if they differ from the auto-detected ones.
- Default advisory source is public data (GitHub Advisory Database, the data Dependabot uses, plus OSV / npm /
  PyPI fallbacks); no login needed. Real Dependabot alerts are used only if the user opted in (Question 2) or
  provides a file. To feed alerts manually:
  `gh api --paginate "repos/OWNER/REPO/dependabot/alerts?state=open&per_page=100" > alerts.json`
  and Dependabot PRs: `gh pr list --author "app/dependabot" --json number,title,url,body > prs.json`.

### 2. Run the pipeline
```bash
python scripts/run_analysis.py <repo-path> --from local|github --out <output-dir> [--use-gh-auth] [--alerts alerts.json] [--prs prs.json]
```
Write the output **outside** the analysed repo (or into a git-ignored folder) so the repo stays clean.
Useful flags: `--source ghsa|osv|npm|dependabot`, `--offline` (skip registry compatibility checks),
`--module-depth N` (module granularity, default 4), `--repo-slug owner/name`, `--no-pdf` (Markdown only), `--verify-identical`, `--from working-tree`.
Stages can also be run individually; see `python scripts/<stage>.py --help`.

If a stage fails, read [references/troubleshooting.md](references/troubleshooting.md) (rate limits, no
network, missing lockfile) instead of guessing. Never invent advisories: if no source works, say so and ask for
`alerts.json` or an `npm audit --json` / `pip-audit` export.

### 3. Sanity-check the evidence
Open `analysis.json` and spot-check at least the top findings:
- Is the **installed** version really what the lockfile says? (Monorepos can have several versions of one package;
  each is a separate finding.)
- For **direct + runtime** packages, open 1-2 of the files listed under usage and confirm the import is real.
- For findings with `usage_found: false` on a runtime package, search the code yourself (dynamic imports,
  framework auto-loading such as pydantic using `email-validator`). Absence of an import never lowers the rating.
- Check the `warnings` field in `analysis.json` meta - it lists degraded sources.

### 4. Review risky upgrades and write notes
Do this for every finding where `breaking.level` is `medium`/`high`, the bump is `major`, the fix needs a
`manifest-bump` or `parent-upgrade`, or the package is app-wide:

1. Read the release notes between installed and fixed versions (GitHub releases / CHANGELOG / migration guide
   via web fetch). Look for removed APIs, changed defaults, new minimum runtime versions, renamed config.
2. Grep the affected files (usage list) for each API the notes say changed.
3. Record the result in `notes.json` (schema in [references/output-formats.md](references/output-formats.md)):
   `changelog`, `breaking_level` (only when you have evidence to override), `breaking_reasons`,
   `api_usage_findings` (`file:line - what`), `extra_tests`, and `risk` + `risk_reason` if exposure differs
   from what the scripts could see (e.g. an internet-facing endpoint uses the vulnerable code path).
4. Never claim tests pass unless you ran them. Offer to run the listed commands; run them only if the user
   asks or already approved running tests.

Rating rules and their rationale: [references/risk-rubric.md](references/risk-rubric.md).

### 5. Re-render and deliver
```bash
python scripts/render_reports.py <output-dir>/analysis.json --notes notes.json --outdir <output-dir>   # rewrites .md, .html and .pdf
```
Deliver both reports in **both formats** (the `.pdf` and `.md` of the report and of the tree; send them to the user / open them), then reply with a short summary only:
counts by risk, the 2-3 findings that need the most care, whether any fix is **likely breaking**, and the
recommended merge order. Do not paste the whole report into chat.

## Output guarantees (what the user asked for)

| Requirement | Where it appears |
|---|---|
| Details of each vulnerability | Report §3 "Advisories" (GHSA/CVE, severity, CVSS, CWE, affected range, fixed in) |
| **Which modules need regression testing** | Report §2 "Regression testing scope" (priority, triggering packages, existing tests, test gaps, manual checks); Tree B |
| What to test | Report §2 and the per-vulnerability §3 checklist; tree "Test" branch |
| Risk Critical / High / Medium / Low | "Project risk" + reasons |
| Breaking change or not | "Breaking change?" Unlikely / Possible / Likely / Unknown + reasons |
| Report format + tree format | `dependabot-impact-report` and `dependabot-impact-tree`, each as `.md` and `.pdf` |

## Principles
- **Evidence over guesses.** Everything in the report traces to a lockfile entry, an advisory, a file:line, or a
  registry field. Label heuristics (name-based test matching, static import tracing) as heuristics.
- **Severity is not risk.** Advisory severity comes from the database; project risk adjusts for exposure
  (runtime vs dev, reachable vs not). Show both.
- **No source code leaves the machine.** Only package names and versions are sent to GitHub/registries.
- Docker images and GitHub Actions are inventoried but not CVE-scanned; say so in the summary when present.

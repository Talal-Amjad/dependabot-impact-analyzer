# Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `GitHub API returned 403` / "rate limit" | Unauthenticated GitHub API allows 60 requests/hour | Wait and re-run (results are cached 6h and other public sources are used as fallback). Optionally opt in to `--use-gh-auth` with your own `gh auth login`; the skill never takes tokens from elsewhere. |
| `no advisory source worked` | No network / blocked hosts | Provide `--alerts alerts.json` (from `gh api`), or try `--source osv` / `--source npm`. Never fabricate advisories. |
| Versions shown as ranges, note "No package-lock.json" | No lockfile committed | Results are approximate. Generate a lockfile (`npm i --package-lock-only`, `uv lock`) and re-run. |
| `requirements.txt` repo reports few packages | Only `==` pins are analysed | Pin or lock dependencies, or use `pip-compile`/`uv pip compile` first. |
| Maven / Gradle packages missing | Versions come from a BOM, parent POM or version catalog | Only literal versions are resolved; export the resolved tree (`mvn dependency:tree`) and review manually. |
| `usage_found: false` for a runtime package | Used indirectly (framework loads it) or dynamic import | Treat the whole component as affected; search for the package name in config and docs. |
| Too many/too few modules | Granularity | `--module-depth 2` (coarser) or `--module-depth 5` (finer). |
| Registry compatibility lookups fail | Offline or registry blocked | Add `--offline`; breaking-change level then relies on semver distance only. |
| Dependabot alerts 404 | Alerts disabled or token lacks `security_events` | Enable Dependabot alerts in repo settings or use the GHSA source. |
| PDF looks plain | No Chrome / Edge / Chromium, WeasyPrint or wkhtmltopdf found, so the built-in writer was used | Install Chrome or Edge for the full-quality layout and re-run `python scripts/render_pdf.py <output-dir>/dependabot-impact-report.md <output-dir>/dependabot-impact-tree.md`. |
| `.pdf` files missing | Report was rendered with `--no-pdf`, or only the Markdown was written by hand | Run `python scripts/render_pdf.py <output-dir>/dependabot-impact-report.md <output-dir>/dependabot-impact-tree.md` |

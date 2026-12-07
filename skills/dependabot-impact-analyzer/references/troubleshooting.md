# Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `GitHub API returned 403` / "rate limit" | Unauthenticated GitHub API allows 60 requests/hour | `export GITHUB_TOKEN=...` (or `gh auth login`); re-run. Large repos need a token. |
| `no advisory source worked` | No network / blocked hosts | Provide `--alerts alerts.json` (from `gh api`), or try `--source osv` / `--source npm`. Never fabricate advisories. |
| Versions shown as ranges, note "No package-lock.json" | No lockfile committed | Results are approximate. Generate a lockfile (`npm i --package-lock-only`, `uv lock`) and re-run. |
| `requirements.txt` repo reports few packages | Only `==` pins are analysed | Pin or lock dependencies, or use `pip-compile`/`uv pip compile` first. |
| Maven / Gradle packages missing | Versions come from a BOM, parent POM or version catalog | Only literal versions are resolved; export the resolved tree (`mvn dependency:tree`) and review manually. |
| `usage_found: false` for a runtime package | Used indirectly (framework loads it) or dynamic import | Treat the whole component as affected; search for the package name in config and docs. |
| Too many/too few modules | Granularity | `--module-depth 2` (coarser) or `--module-depth 5` (finer). |
| Registry compatibility lookups fail | Offline or registry blocked | Add `--offline`; breaking-change level then relies on semver distance only. |
| Dependabot alerts 404 | Alerts disabled or token lacks `security_events` | Enable Dependabot alerts in repo settings or use the GHSA source. |
| No PDF created ("No PDF engine found") | No Chrome / Edge / Chromium, WeasyPrint or wkhtmltopdf on the machine | Install Chrome or Edge, or `pip install weasyprint`, then run `python scripts/render_pdf.py <output-dir>/dependabot-impact-report.md <output-dir>/dependabot-impact-tree.md`. Or open the `.html` file in any browser and Print → Save as PDF (landscape). |

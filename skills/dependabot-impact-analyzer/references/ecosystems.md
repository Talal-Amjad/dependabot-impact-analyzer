# Supported ecosystems

| Language / tool | Manifests & lockfiles read | Usage tracing | Advisory lookup |
|---|---|---|---|
| JavaScript / TypeScript (npm) | package.json + package-lock.json / npm-shrinkwrap.json (full graph); yarn.lock, pnpm-lock.yaml (flat) | import/require/css-import, scripts, configs | GHSA, OSV, npm bulk |
| Python | pyproject.toml + uv.lock / poetry.lock, Pipfile.lock, pinned requirements*.txt | `import` statements (with name aliases) | GHSA, OSV |
| Go | go.mod (+ go.sum) | import paths | GHSA, OSV |
| Rust | Cargo.toml + Cargo.lock | text match | GHSA, OSV |
| Java / Kotlin | pom.xml, build.gradle(.kts) literal coordinates | `import group.*` | GHSA, OSV |
| .NET (C#/F#/VB) | *.csproj / *.fsproj, packages.lock.json | `using` | GHSA, OSV |
| PHP | composer.json + composer.lock | `use` statements | GHSA, OSV |
| Ruby | Gemfile + Gemfile.lock | text match | GHSA, OSV |
| Dart / Flutter | pubspec.lock | `package:` imports | GHSA, OSV |
| Swift | Package.resolved | text match | GHSA, OSV |
| Any other language | not inventoried | n/a | export an advisory list and pass `--alerts` |

Also inventoried (not CVE-scanned): Dockerfile `FROM` images, GitHub Actions `uses:` references, and
`.github/dependabot.yml` update configuration.

## Adding an ecosystem

1. Add `parse_<eco>` to `scripts/scan_inventory.py` returning `{ecosystem, packages: [...]}` and register it in `inventory()`.
2. Map names in `GH_ECO` / `OSV_ECO` in `scripts/fetch_advisories.py`.
3. Add source extensions and an import regex in `scripts/trace_usage.py`, plus test commands in `test_commands()`.
4. Add a fix command in `fix_strategy()` in `scripts/assess_risk.py`.
5. Add a unit test under `tests/`.

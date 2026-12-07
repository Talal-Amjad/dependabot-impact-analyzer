# Contributing

Thanks for helping! The most valuable contributions are **new ecosystems**, **better usage tracing** and
**real-world bug reports** (please attach a sanitised `analysis.json` snippet, never private source code).

## Setup
No dependencies: Python 3.10+ standard library only.

```bash
python tools/validate_skill.py            # checks SKILL.md against the Agent Skills spec
python -m unittest discover -s tests -v   # offline tests using tests/fixtures/demo
```

## Guidelines
- Keep `SKILL.md` under 500 lines; put detail in `references/` (one level deep).
- Scripts must stay dependency-free, print errors to stderr, and never send source code anywhere. Only package
  names and versions may leave the machine.
- Every heuristic must be labelled as a heuristic in the output.
- Add a test (and fixture files if needed) for every parser or rule you add. Tests must run offline.
- See `skills/dependabot-impact-analyzer/references/ecosystems.md` for how to add an ecosystem.

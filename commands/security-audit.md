---
description: Audit the code for security problems (unprotected API endpoints and pages, secrets, injection, misconfiguration); one report in Markdown and PDF
argument-hint: "[path-to-project]  (optional, defaults to the current folder)"
---

Run the **code-security-audit** skill now and produce the report.

Target project: `$ARGUMENTS` (if empty, the current working directory). Ask a short question only if that folder has
no source code or holds several unrelated projects.

1. **STOP and ask ONE question before doing anything else** (your very first action must be a call to the `AskUserQuestion` tool; if it is unavailable, ask in plain text and wait; do not read files or run scripts until the user has answered. The scripts also refuse to run without `--from`, so do not guess the choice): "What should I analyze?" with exactly these 2 options:
   1. **Default branch (Recommended)** (`--from local`)
   2. **Current branch** (`--from current`)
2. **Credentials: none are used.** Never ask for or take a GitHub token; never take one from the git remote,
   `.git/config`, `.env` or the environment. Never print secret values found in the code.
3. **Run** `scripts/run_audit.py <repo> --from <choice> --out <folder outside the project>` (or `<project>/.security-audit/`
   if the user has no preference). The output folder must end up with only `security-audit-report.md` and
   `security-audit-report.pdf`.
4. **Check** every Critical and High finding in the code before reporting it (see the skill).
5. **Deliver** the `.pdf` and `.md`, then summarise briefly: commit analysed, counts by severity, what to fix first, and what a
   static scan cannot cover. Do not paste the whole report into the chat.

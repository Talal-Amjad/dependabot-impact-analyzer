#!/usr/bin/env python3
"""Validate every skill under skills/ against the Agent Skills specification (agentskills.io)."""
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "skills")
ALLOWED = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}


def frontmatter(text):
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        return None
    data, key = {}, None
    for line in m.group(1).splitlines():
        if re.match(r"^\s+\S", line) and key:
            data[key] = (data[key] + " " + line.strip()).strip() if isinstance(data[key], str) else data[key]
            continue
        k, _, v = line.partition(":")
        key = k.strip()
        data[key] = v.strip().strip("\"'")
    return data


def check(skill_dir):
    errs = []
    name = os.path.basename(skill_dir)
    p = os.path.join(skill_dir, "SKILL.md")
    if not os.path.exists(p):
        return ["%s: SKILL.md missing" % name]
    text = open(p, encoding="utf-8").read()
    fm = frontmatter(text)
    if fm is None:
        return ["%s: YAML frontmatter missing" % name]
    for k in fm:
        if k not in ALLOWED and not k.startswith(("  ", "author", "version")):
            errs.append("unknown frontmatter key: %s" % k)
    n = fm.get("name", "")
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", n) or len(n) > 64:
        errs.append("name '%s' must be lowercase alphanumeric+hyphens, <=64 chars, no leading/trailing/double hyphen" % n)
    if n != name:
        errs.append("name '%s' must match directory '%s'" % (n, name))
    d = fm.get("description", "")
    if not d or len(d) > 1024:
        errs.append("description must be 1-1024 chars (got %d)" % len(d))
    if "<" in d or ">" in d:
        errs.append("description must not contain angle brackets")
    if len(fm.get("compatibility", "")) > 500:
        errs.append("compatibility must be <=500 chars")
    lines = text.count("\n")
    if lines > 500:
        errs.append("SKILL.md has %d lines; keep it under 500" % lines)
    for ref in re.findall(r"\]\((references/[^)#]+|scripts/[^)#]+|assets/[^)#]+)\)", text):
        if not os.path.exists(os.path.join(skill_dir, ref)):
            errs.append("broken link: %s" % ref)
    return ["%s: %s" % (name, e) for e in errs]


def main():
    bad = []
    skills = [os.path.join(ROOT, d) for d in sorted(os.listdir(ROOT)) if os.path.isdir(os.path.join(ROOT, d))]
    for s in skills:
        bad += check(s)
    for b in bad:
        print("FAIL", b)
    print("%d skill(s) checked, %d problem(s)" % (len(skills), len(bad)))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

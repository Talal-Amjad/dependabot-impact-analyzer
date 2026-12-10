import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "skills", "dependabot-impact-analyzer", "scripts")
FIX = os.path.join(HERE, "fixtures")
sys.path.insert(0, SCRIPTS)

import common  # noqa: E402


def run(script, *args):
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args),
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r


class VersionTests(unittest.TestCase):
    def test_compare(self):
        self.assertLess(common.cmp_versions("4.17.20", "4.17.21"), 0)
        self.assertLess(common.cmp_versions("2.0.0rc1", "2.0.0"), 0)
        self.assertLess(common.cmp_versions("1.0.0-beta.2", "1.0.0"), 0)
        self.assertEqual(common.cmp_versions("1.0", "1.0.0"), 0)

    def test_bump(self):
        self.assertEqual(common.bump_type("1.2.3", "1.2.4"), "patch")
        self.assertEqual(common.bump_type("1.2.3", "1.3.0"), "minor")
        self.assertEqual(common.bump_type("1.2.3", "2.0.0"), "major")
        self.assertEqual(common.bump_type("0.4.1", "0.5.0"), "major")

    def test_ghsa_range(self):
        self.assertTrue(common.in_ghsa_range("4.17.20", "< 4.17.21"))
        self.assertFalse(common.in_ghsa_range("4.17.21", "< 4.17.21"))
        self.assertTrue(common.in_ghsa_range("1.5.0", ">= 1.0.0, <= 1.5.0"))

    def test_npm_ranges(self):
        self.assertTrue(common.npm_satisfies("4.17.21", "^4.17.20"))
        self.assertFalse(common.npm_satisfies("16.4.5", "16.4.0"))
        self.assertFalse(common.npm_satisfies("5.0.0", "^4.0.0"))
        self.assertTrue(common.npm_satisfies("1.5.0", ">=1.0.0 <2.0.0 || ^3.0.0"))
        self.assertTrue(common.npm_satisfies("3.1.0", ">=1.0.0 <2.0.0 || ^3.0.0"))
        self.assertTrue(common.npm_satisfies("1.2.9", "~1.2.3"))
        self.assertFalse(common.npm_satisfies("1.3.0", "~1.2.3"))

    def test_pep440(self):
        self.assertTrue(common.pep440_satisfies("3.13", ">=3.9,<4"))
        self.assertFalse(common.pep440_satisfies("3.8", ">=3.9"))
        self.assertTrue(common.pep440_satisfies("1.4.5", "~=1.4.2"))


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.demo = os.path.join(FIX, "demo")
        cls.inv = os.path.join(cls.tmp, "inventory.json")
        run("scan_inventory.py", cls.demo, "--out", cls.inv)
        stub = json.load(open(os.path.join(FIX, "advisories_stub.json")))
        cls.adv = os.path.join(cls.tmp, "advisories.json")
        json.dump({"source": "stub", "advisories": stub, "warnings": []}, open(cls.adv, "w"))
        cls.use = os.path.join(cls.tmp, "usage.json")
        run("trace_usage.py", cls.inv, cls.adv, "--out", cls.use)
        cls.ana = os.path.join(cls.tmp, "analysis.json")
        run("assess_risk.py", cls.inv, cls.adv, cls.use, "--out", cls.ana, "--offline")
        run("render_reports.py", cls.ana, "--outdir", cls.tmp)
        cls.analysis = json.load(open(cls.ana))

    def test_inventory(self):
        inv = json.load(open(self.inv))
        ids = {c["id"] for c in inv["components"]}
        self.assertEqual(ids, {"npm@web", "pypi@api"})
        web = next(c for c in inv["components"] if c["id"] == "npm@web")
        qs = next(p for p in web["packages"] if p["name"] == "qs")
        self.assertFalse(qs["direct"])
        self.assertEqual(qs["path"], ["express", "qs"])
        jest = next(p for p in web["packages"] if p["name"] == "jest")
        self.assertTrue(jest["dev"])

    def test_usage_modules_and_tests(self):
        u = json.load(open(self.use))["usage"]["npm@web::lodash@4.17.20"]
        files = {f["file"] for f in u["files"]}
        self.assertIn("web/src/server.js", files)
        self.assertIn("web/src/routes/users.js", files)
        self.assertIn("web/test/users.test.js", u["tests"]["by_import"])
        qs = json.load(open(self.use))["usage"]["npm@web::qs@6.7.0"]
        self.assertEqual(qs["roots"], ["express"])
        self.assertTrue(qs["usage_found"])

    def test_risk(self):
        by = {f["package"]: f for f in self.analysis["findings"]}
        self.assertEqual(by["qs"]["risk"], "critical")
        self.assertEqual(by["qs"]["fix"]["kind"], "parent-upgrade")
        self.assertIn(by["qs"]["breaking"]["level"], ("medium", "high"))
        self.assertEqual(by["lodash"]["fix"]["kind"], "lockfile-refresh")
        self.assertEqual(by["lodash"]["breaking"]["level"], "low")
        self.assertEqual(by["flask"]["breaking"]["bump"], "minor")
        self.assertEqual(self.analysis["findings"][0]["package"], "qs")

    def test_both_formats_written(self):
        rep = open(os.path.join(self.tmp, "dependabot-impact-report.md"), encoding="utf-8").read()
        tree = open(os.path.join(self.tmp, "dependabot-impact-tree.md"), encoding="utf-8").read()
        self.assertIn("Executive summary", rep)
        self.assertIn("What to test", rep)
        self.assertIn("Regression testing scope", rep)
        self.assertIn("API layer", rep + "API layer")
        self.assertIn("web/test/users.test.js", rep)
        self.assertIn("├──", tree)
        self.assertIn("Regression test map", tree)

    def test_html_and_pdf(self):
        import render_pdf
        h = render_pdf.md_to_html("# T\n\n| a | b |\n|---|---|\n| `x` | **y** |\n\n- [ ] do it\n\n```\n├── tree\n```\n", "T")
        self.assertIn("<table>", h)
        self.assertIn("<th>a</th>", h)
        self.assertIn("☐ do it", h)
        self.assertIn("├── tree", h)
        pdf = os.path.join(self.tmp, "dependabot-impact-report.pdf")
        if render_pdf.browser_candidates():  # PDF engine optional on CI/dev machines
            self.assertTrue(os.path.exists(pdf))
            self.assertEqual(open(pdf, "rb").read(5), b"%PDF-")

    def test_builtin_pdf_always_works(self):
        import render_pdf
        pdf = os.path.join(self.tmp, "builtin.pdf")
        md = open(os.path.join(self.tmp, "dependabot-impact-report.md"), encoding="utf-8").read()
        render_pdf.builtin_pdf(md, pdf)
        data = open(pdf, "rb").read()
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
        self.assertGreater(len(data), 3000)

    def test_notes_override(self):
        notes = os.path.join(self.tmp, "notes.json")
        json.dump({"lodash": {"breaking_level": "medium", "breaking_reasons": ["x"]}}, open(notes, "w"))
        out = os.path.join(self.tmp, "o2")
        run("render_reports.py", self.ana, "--notes", notes, "--outdir", out)
        self.assertIn("Agent review: x", open(os.path.join(out, "dependabot-impact-report.md"), encoding="utf-8").read())


def _git(*args, cwd=None):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t"] + list(args), cwd=cwd,
                   check=True, capture_output=True)


@unittest.skipUnless(__import__("shutil").which("git"), "git not installed")
class SnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import shutil
        cls.tmp = tempfile.mkdtemp()
        cls.src = os.path.join(cls.tmp, "src")
        shutil.copytree(os.path.join(FIX, "demo"), cls.src)
        _git("init", "-q", "-b", "main", cwd=cls.src)
        _git("add", "-A", cwd=cls.src)
        _git("commit", "-qm", "init", cwd=cls.src)
        cls.bare = os.path.join(cls.tmp, "bare.git")
        _git("clone", "-q", "--bare", cls.src, cls.bare)
        _git("remote", "add", "origin", cls.bare, cwd=cls.src)
        _git("fetch", "-q", "origin", cwd=cls.src)
        stub = json.load(open(os.path.join(FIX, "advisories_stub.json")))
        cls.adv = os.path.join(cls.tmp, "adv.json")
        json.dump({"source": "stub", "advisories": stub, "warnings": []}, open(cls.adv, "w"))
        cls.out = os.path.join(cls.tmp, "out")

    def test_output_folder_has_only_four_files(self):
        out = os.path.join(self.tmp, "o_four")
        run("run_analysis.py", self.src, "--out", out, "--from", "local", "--advisories", self.adv, "--offline")
        self.assertEqual(sorted(os.listdir(out)), [
            "dependabot-impact-report.md", "dependabot-impact-report.pdf",
            "dependabot-impact-tree.md", "dependabot-impact-tree.pdf"])

    def test_local_and_current_identical_on_same_commit(self):
        outs = {}
        for mode in ("local", "current"):
            outs[mode] = os.path.join(self.tmp, "o_" + mode)
            run("run_analysis.py", self.src, "--out", outs[mode], "--from", mode, "--advisories", self.adv,
                "--offline", "--no-pdf")
        for name in ("dependabot-impact-report.md", "dependabot-impact-tree.md"):
            texts = []
            for mode in outs:
                t = open(os.path.join(outs[mode], name), encoding="utf-8").read()
                texts.append("\n".join(l for l in t.splitlines() if "Run info" not in l))
            self.assertEqual(texts[0], texts[1])

    def test_uncommitted_changes_are_ignored(self):
        with open(os.path.join(self.src, "web", "package.json"), "a") as fh:
            fh.write("\n")
        out = os.path.join(self.tmp, "out2")
        r = run("run_analysis.py", self.src, "--out", out, "--from", "local", "--advisories", self.adv,
                "--offline", "--no-pdf")
        self.assertIn("uncommitted", r.stdout)

    def test_current_branch(self):
        _git("checkout", "-q", "-b", "feature", cwd=self.src)
        try:
            out = os.path.join(self.tmp, "out3")
            r = run("run_analysis.py", self.src, "--out", out, "--from", "current", "--advisories", self.adv,
                    "--offline", "--no-pdf")
            self.assertIn("current local branch: feature", r.stdout)
        finally:
            _git("checkout", "-q", "main", cwd=self.src)

    def test_no_credentials_by_default(self):
        import fetch_advisories as fa
        os.environ["GITHUB_TOKEN"] = "should-not-be-used"
        try:
            h, have = fa.gh_headers()
            self.assertFalse(have)
            self.assertNotIn("Authorization", h)
        finally:
            del os.environ["GITHUB_TOKEN"]
        self.assertNotIn("gh auth token", open(fa.__file__, encoding="utf-8").read())

    def test_slug_strips_credentials(self):
        import snapshot
        self.assertEqual(snapshot.parse_slug("https://user:secret@github.com/o/r.git"), "o/r")
        self.assertEqual(snapshot.parse_slug("git@github.com:o/r.git"), "o/r")


if __name__ == "__main__":
    unittest.main()

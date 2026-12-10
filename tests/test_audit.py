import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "skills", "code-security-audit", "scripts")
VULN = os.path.join(HERE, "fixtures", "vuln_app")


def run(script, *args):
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, script)] + list(args), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        global VULN
        src = os.path.join(cls.tmp, "vuln_app")
        shutil.copytree(os.path.join(HERE, "fixtures", "vuln_app"), src)
        with open(os.path.join(src, ".env"), "w") as fh:      # created at test time: no secret-like file in the repo
            fh.write("DATABASE_URL=postgres://admin:realpass@db/prod\nSECRET_KEY=abc123def456\n")
        with open(os.path.join(src, "py_api", "settings.py"), "w") as fh:
            fh.write('DB = "postgres://admin:S3cretPass@db.example.com/prod"\nSTRIPE_KEY = "rk_live_51Habcdefghijklmnop"\n')
        VULN = src
        cls.audit = os.path.join(cls.tmp, "audit.json")
        run("audit_code.py", VULN, "--out", cls.audit, "--name", "vuln")
        cls.d = json.load(open(cls.audit))
        cls.titles = [(f["title"], f["file"]) for f in cls.d["findings"]]

    def has(self, title_part, file_part=""):
        return any(title_part in t and file_part in f for t, f in self.titles)

    def ep(self, method, path):
        return next(e for e in self.d["endpoints"] if e["method"] == method and e["path"] == path)

    def test_admin_without_auth_is_critical(self):
        for f in ("server/app.js", "py_api/main.py"):
            self.assertTrue(any(x["severity"] == "critical" and x["file"] == f and "Admin" in x["title"]
                                for x in self.d["findings"]), f)

    def test_admin_without_role_check(self):
        self.assertTrue(self.has("checks login but no role", "server/app.js"))
        self.assertTrue(self.has("checks login but no role", "py_api/main.py"))
        self.assertTrue(self.ep("GET", "/admin/ok")["role_check"])      # AdminUser alias counts as a role check

    def test_protected_and_unprotected_detection(self):
        self.assertEqual(self.ep("GET", "/me")["auth"], "protected")
        self.assertEqual(self.ep("GET", "/admin/export")["auth"], "unprotected")
        self.assertEqual(self.ep("POST", "/api/orders")["auth"], "unprotected")
        self.assertEqual(self.ep("GET", "/api/users/:id")["auth"], "protected")

    def test_idor_and_webhook(self):
        self.assertTrue(self.has("Object-level authorization", "py_api/main.py"))
        self.assertTrue(self.has("Webhook endpoint", "py_api/main.py"))

    def test_frontend_guards(self):
        by = {r["path"]: r for r in self.d["routes"]}
        self.assertEqual(by["/dashboard"]["guard"], "guarded")
        self.assertEqual(by["/admin/users"]["guard"], "unguarded")
        self.assertEqual(by["/billing"]["guard"], "unguarded")
        self.assertTrue(self.has("Private-looking page has no route guard", "client/src/App.jsx"))
        self.assertTrue(self.has("Admin page guarded by login only", "client/src/App.jsx"))

    def test_standard_checks(self):
        for part in ("SQL built", "Dynamic code evaluation", "Environment file committed", "CORS allows any origin",
                     "Cookie set without", "JWT signing secret", "localStorage", "open redirect", "Raw HTML",
                     "No rate limiting", "No security headers", "Container runs as root",
                     "Credentials embedded in a connection URL", "Possible hard-coded key"):
            self.assertTrue(self.has(part), part)

    def test_report_masks_secrets_and_has_only_two_files(self):
        out = os.path.join(self.tmp, "out")
        run("run_audit.py", VULN, "--from", "working-tree", "--out", out)
        self.assertEqual(sorted(os.listdir(out)), ["security-audit-report.md", "security-audit-report.pdf"])
        md = open(os.path.join(out, "security-audit-report.md"), encoding="utf-8").read()
        self.assertNotIn("realpass", md)
        self.assertNotIn("supersecretjwtkey123", md)
        self.assertIn("How to verify", md)

    def test_choice_is_required(self):
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "run_audit.py"), VULN], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("CHOICE REQUIRED", r.stderr)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_commit_snapshot_header(self):
        src = os.path.join(self.tmp, "repo")
        shutil.copytree(VULN, src)
        for args in (["init", "-q", "-b", "main"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
            subprocess.run(["git"] + args, cwd=src, check=True, capture_output=True)
        out = os.path.join(self.tmp, "out2")
        run("run_audit.py", src, "--from", "local", "--out", out, "--no-pdf")
        md = open(os.path.join(out, "security-audit-report.md"), encoding="utf-8").read()
        self.assertIn("branch `main` @ commit", md)


if __name__ == "__main__":
    unittest.main()

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from pamvet.cli import main

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")
DIRTY = os.path.join(EXAMPLES, "pam.d")
CLEAN = os.path.join(EXAMPLES, "clean-pam.d")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, name="sshd"):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_example_dir_exits_one(self):
        code, out, _ = self.run_cli([DIRTY])
        self.assertEqual(code, 1)
        self.assertIn("auth-pam-permit", out)

    def test_clean_dir_exits_zero(self):
        code, out, _ = self.run_cli([CLEAN])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([DIRTY, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_medium(self):
        path = self.write("auth required pam_rootok.so\nauth required pam_unix.so\n")
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli([path, "--fail-on", "medium"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        code, out, _ = self.run_cli([DIRTY, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 7)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "pam-exec" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/pam.d/sshd"])
        self.assertEqual(code, 2)

    def test_broken_line_exits_two(self):
        path = self.write("bogus required pam_unix.so\n")
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("line 1", err)

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("auth-pam-permit", out)

    def test_service_name_in_output(self):
        _, out, _ = self.run_cli([DIRTY, "--fail-on", "never"])
        self.assertIn("login:4", out)


if __name__ == "__main__":
    unittest.main()

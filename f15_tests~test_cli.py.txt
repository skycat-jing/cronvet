import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cronvet.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = os.path.join(os.path.dirname(HERE), "examples")


def call(argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_list_rules(self):
        code, out, _ = call(["--list-rules"])
        self.assertEqual(code, 0)
        lines = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(len(lines), 11)
        self.assertTrue(any(line.startswith("pipe-to-shell") for line in lines))

    def test_vulnerable_example_exits_one(self):
        path = os.path.join(EXAMPLES, "vulnerable.crontab")
        code, out, _ = call([path, "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("pipe-to-shell", out)
        self.assertIn("secret-in-command", out)
        self.assertIn("dangerous-rm", out)
        self.assertIn("invalid-schedule", out)

    def test_clean_example_exits_zero(self):
        path = os.path.join(EXAMPLES, "clean.crontab")
        code, out, _ = call([path])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_system_example_flags_root(self):
        path = os.path.join(EXAMPLES, "system", "crontab")
        code, out, _ = call([path, "--fail-on", "medium"])
        self.assertEqual(code, 1)
        self.assertIn("root-cron-job", out)

    def test_json_output(self):
        path = os.path.join(EXAMPLES, "vulnerable.crontab")
        code, out, _ = call([path, "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["files_scanned"], 1)
        self.assertGreaterEqual(data["entries_scanned"], 7)
        rules = {f["rule"] for f in data["findings"]}
        self.assertIn("insecure-path", rules)
        self.assertTrue(all("source" in f for f in data["findings"]))

    def test_fail_on_never(self):
        path = os.path.join(EXAMPLES, "vulnerable.crontab")
        code, _, _ = call([path, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_directory_scan(self):
        code, out, _ = call([EXAMPLES, "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("3 file(s)", out)

    def test_missing_file(self):
        code, _, err = call(["/nonexistent/crontab"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = call([tmp])
            self.assertEqual(code, 2)
            self.assertIn("no crontab files", err)

    def test_user_flag_overrides_system_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "crontab")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("0 2 * * * /usr/bin/job.sh > /dev/null 2>&1\n")
            code, out, _ = call([path, "--user"])
            self.assertEqual(code, 0)
            self.assertIn("no findings", out)


if __name__ == "__main__":
    unittest.main()

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from shellvet.cli import main


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, name="t.sh"):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_clean_script_exits_zero(self):
        path = self.write('#!/bin/bash\nset -euo pipefail\necho "ok"\n')
        code, out, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_high_finding_exits_one(self):
        path = self.write('#!/bin/bash\nset -euo pipefail\neval "$1"\n')
        code, out, _ = self.run_cli([path])
        self.assertEqual(code, 1)
        self.assertIn("eval-usage", out)

    def test_fail_on_never(self):
        path = self.write('#!/bin/bash\nset -euo pipefail\neval "$1"\n')
        code, _, _ = self.run_cli([path, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_json_output(self):
        path = self.write('#!/bin/bash\nset -euo pipefail\neval "$1"\n')
        code, out, _ = self.run_cli([path, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertTrue(any(f["rule"] == "eval-usage" for f in payload["findings"]))

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/nope.sh"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_directory_scan_finds_sh(self):
        path = self.write('#!/bin/bash\nset -euo pipefail\neval "$1"\n', "a.sh")
        code, out, _ = self.run_cli([os.path.dirname(path), "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("eval-usage", out)

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("curl-pipe-shell", out)

    def test_snippet_shows_line(self):
        path = self.write('#!/bin/bash\nset -euo pipefail\neval "$1"\n')
        _, out, _ = self.run_cli([path, "--fail-on", "never"])
        self.assertIn('eval "$1"', out)


if __name__ == "__main__":
    unittest.main()

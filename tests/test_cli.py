import io
import json
import os
import tempfile
import unittest

from mcp_config_audit.cli import main

RISKY = "examples/risky-config.json"
SAFE = "examples/safe-config.json"


def run(argv, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    try:
        code = main(argv, stdin=io.StringIO(stdin_text), stdout=out, stderr=err)
    except SystemExit as exit_:
        code = exit_.code
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_risky_exits_1_and_safe_exits_0(self):
        self.assertEqual(run([RISKY])[0], 1)
        self.assertEqual(run([SAFE])[0], 0)

    def test_text_report_mentions_rules_and_fixes(self):
        _, out, _ = run([RISKY])
        for expected in ("MCP001", "MCP007", "fix:", "11 findings"):
            self.assertIn(expected, out)

    def test_secret_values_never_printed(self):
        text = json.dumps({"mcpServers": {"s": {"command": "x", "env": {"API_KEY": "TOPSECRETVALUE99"}}}})
        for fmt in ("text", "json"):
            _, out, err = run(["-", "--format", fmt], stdin_text=text)
            self.assertNotIn("TOPSECRETVALUE99", out + err)

    def test_json_format(self):
        code, out, _ = run([RISKY, "--format", "json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["counts"]["high"], 8)
        self.assertEqual(data["files"][0]["path"], RISKY)
        self.assertEqual(len(data["files"][0]["findings"]), 11)

    def test_fail_on_levels(self):
        low_only = json.dumps({"mcpServers": {"s": {"url": "http://192.168.1.5/mcp"}}})
        self.assertEqual(run(["-", "--fail-on", "low"], low_only)[0], 1)
        self.assertEqual(run(["-", "--fail-on", "medium"], low_only)[0], 0)
        self.assertEqual(run([RISKY, "--fail-on", "never"])[0], 0)
        medium_only = json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["some-server"]}}})
        self.assertEqual(run(["-", "--fail-on", "high"], medium_only)[0], 0)
        self.assertEqual(run(["-"], medium_only)[0], 1)

    def test_stdin(self):
        text = json.dumps({"servers": {"s": {"command": "npx", "args": ["x"]}}})
        code, out, _ = run(["-"], stdin_text=text)
        self.assertEqual(code, 1)
        self.assertIn("MCP002", out)

    def test_errors_exit_2(self):
        self.assertEqual(run(["does-not-exist.json"])[0], 2)
        self.assertEqual(run(["-"], stdin_text="{nope")[0], 2)
        code, _, err = run(["-"], stdin_text="{}")
        self.assertEqual(code, 2)
        self.assertIn("no MCP servers found", err)

    def test_one_bad_file_does_not_hide_the_others(self):
        code, out, err = run(["does-not-exist.json", RISKY])
        self.assertEqual(code, 2)
        self.assertIn("MCP001", out)
        self.assertIn("cannot read", err)

    def test_multiple_files_and_a_real_temp_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "mcp.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('{"mcpServers": {"s": {"command": "sudo", "args": ["x"]}}}')
            code, out, _ = run([path, SAFE])
        self.assertEqual(code, 1)
        self.assertIn("MCP006", out)

    def test_binary_file_exits_2_without_crashing(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "blob.json")
            with open(path, "wb") as handle:
                handle.write(b"\xff\xfe\x00\x80")
            code, _, err = run([path])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_usage_error_exits_2(self):
        self.assertEqual(run([])[0], 2)
        self.assertEqual(run([RISKY, "--fail-on", "bogus"])[0], 2)


if __name__ == "__main__":
    unittest.main()

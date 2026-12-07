"""The hook never waits past its timeouts (#4190, #3923).

Two hangs seen on hermes: (1) subprocess.run(timeout=) killed only checkov's PyInstaller bootloader and then waited
forever on the pipe its python child still held; (2) the MCP confirmation read replies with a blocking readline, so
its deadline never fired when the MCP server's own checkov stalled on a full stdout pipe.
Run: python3 -m unittest discover -s scripts/aikido/tests
"""

import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import aikido_hook as h  # noqa: E402


class RunTimeout(unittest.TestCase):
    def test_orphan_holding_the_pipe_does_not_hang(self):
        # The shell exits at once but leaves a sleeper that keeps stdout open, like checkov's worker.
        t0 = time.time()
        with self.assertRaises(subprocess.TimeoutExpired):
            h.run(["bash", "-c", "sleep 60 & sleep 60"], timeout=1)
        self.assertLess(time.time() - t0, 10)

    def test_normal_output_is_captured(self):
        p = h.run(
            ["bash", "-c", "head -c 300000 /dev/zero | tr '\\0' x; echo done >&2"], timeout=20
        )
        self.assertEqual(len(p.stdout), 300000)
        self.assertEqual(p.stderr.strip(), b"done")


class McpStall(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.saved = dict(h.TOOL_TIMEOUT), h.MCP_TOTAL

    def tearDown(self):
        h.TOOL_TIMEOUT.clear()
        h.TOOL_TIMEOUT.update(self.saved[0])
        h.MCP_TOTAL = self.saved[1]

    def fake_mcp(self, body):
        path = os.path.join(self.tmp, "fake-mcp")
        pathlib.Path(path).write_text("#!/usr/bin/env python3\n" + textwrap.dedent(body))
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return {"mcp": path}

    def test_silent_server_is_killed_and_reported(self):
        h.TOOL_TIMEOUT["mcp"] = 1
        tools = self.fake_mcp("import time\ntime.sleep(120)\n")
        t0 = time.time()
        with self.assertRaises(h.ToolUnavailable) as cm:
            h.mcp_confirm(tools, self.tmp, ["a.yml", "b.yml"], "APIARY")
        self.assertLess(time.time() - t0, 15)
        self.assertIn("stalled", str(cm.exception))

    def test_stalled_batch_is_split_and_the_rest_still_answers(self):
        h.TOOL_TIMEOUT["mcp"] = 2
        tools = self.fake_mcp("""
            import json, sys, time
            for line in sys.stdin:
                m = json.loads(line)
                if m.get("method") == "initialize":
                    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {}}), flush=True)
                elif m.get("method") == "tools/call":
                    paths = m["params"]["arguments"]["paths"]
                    if any(p.endswith("heavy.yml") for p in paths):
                        time.sleep(120)
                    issues = [{"issue_file": p.rsplit("/", 1)[-1], "issue_rule_id": "r", "issue_start_line": 1, "issue_severity": 10,
                               "issue_title": "t"} for p in paths]
                    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [
                        {"type": "text", "text": json.dumps({"issues": issues})}]}}), flush=True)
        """)
        for f in ("a.yml", "heavy.yml"):
            pathlib.Path(self.tmp, f).write_text("x: 1\n")
        # Without the heavy file everything is answered.
        got = h.mcp_confirm(tools, self.tmp, ["a.yml"], "APIARY")
        self.assertEqual([x["file"] for x in got], ["a.yml"])
        # With it, the failure names the heavy file only.
        with self.assertRaises(h.ToolUnavailable) as cm:
            h.mcp_confirm(tools, self.tmp, ["a.yml", "heavy.yml"], "APIARY")
        self.assertIn("heavy.yml", str(cm.exception))
        self.assertNotIn("a.yml,", str(cm.exception))


if __name__ == "__main__":
    unittest.main()

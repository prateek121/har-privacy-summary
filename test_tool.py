import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class CliTests(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run([sys.executable, str(Path(__file__).with_name("tool.py")), *args],
                              capture_output=True, text=True)

    def input_file(self, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "input"
        path.write_bytes(data)
        return str(path)

    def test_counts_without_values(self):
        import json
        entry = {"request": {"url": "https://secret.example/?key=secret",
                             "headers": [{"name": "Authorization", "value": "secret"}],
                             "postData": {"text": "secret"}},
                 "response": {"cookies": [{"value": "secret"}], "content": {"text": ""}}}
        data = json.dumps({"log": {"entries": [entry, entry]}}).encode()
        result = self.run_tool(self.input_file(data))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout),
                         dict.fromkeys(["entries", "query", "authorization", "cookies",
                                        "request_body", "response_body"], 2))
        self.assertNotIn("secret", result.stdout + result.stderr)

    def test_empty_capture(self):
        import json
        result = self.run_tool(self.input_file(b'{"log":{"entries":[]}}'))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(sum(json.loads(result.stdout).values()), 0)

    def test_invalid_capture(self):
        for value in [b"secret", b'{"log":{"entries":[{"secret":42}]}}', b"null"]:
            result = self.run_tool(self.input_file(value))
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("secret", result.stdout + result.stderr)

    def test_support_summary_outputs_only_counts(self):
        import json
        entry = {
            "request": {
                "url": "https://canary-host.example/canary-path?key=canary-query",
                "headers": [{"name": "Authorization", "value": "canary-auth"},
                            {"name": "canary-header", "value": "canary-value"}],
                "postData": {"text": "canary-request-body"},
            },
            "response": {
                "cookies": [{"name": "canary-cookie-name", "value": "canary-cookie-value"}],
                "content": {"text": "canary-response-body"},
            },
        }
        data = json.dumps({"log": {"entries": [entry]}}).encode()
        result = self.run_tool("--support-summary", self.input_file(data))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines(), [
            "Total entries: 1", "Entries with cookies: 1",
            "Entries with authorization headers: 1", "Entries with query parameters: 1",
            "Entries with request bodies: 1", "Entries with response bodies: 1",
        ])
        self.assertEqual(result.stderr, "")

    def test_support_errors_do_not_echo_private_values(self):
        for value in [b'{"private":"canary-broken-json"',
                      b'{"log":{"entries":[{"request":{"url":"https://[canary-host"},"response":{}}]}}']:
            result = self.run_tool("--support-summary", self.input_file(value))
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "Cannot read or interpret HAR input.\n")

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

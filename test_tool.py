import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class CliTests(unittest.TestCase):
    def test_ticket_contract(self):
        import json
        capture = Path(__file__).parent / "examples" / "support-ticket.har"
        result = self.run_tool("--include-fragments", capture)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {
            "entries": 2, "authorization": 1, "cookies": 1, "query": 1,
            "request_body": 1, "response_body": 1, "fragment": 1})
        self.assertEqual(result.stderr, "")
        self.assertNotIn("private-", result.stdout)

    def test_malformed_ticket_data_does_not_produce_counts(self):
        import json
        for entry in ({"request": {"url": None}, "response": {}},
                      {"request": {"url": "/?key=private-marker", "queryString": {}}, "response": {}},
                      {"request": {"url": "/"}, "response": {"content": "private-marker"}}):
            file = self.input_file(json.dumps({"log": {"entries": [entry]}}).encode())
            result = self.run_tool("--include-fragments", file)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("private-marker", result.stderr)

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

    def test_redirect_queries_count_once_per_entry(self):
        import json
        target = "/callback?code=canary"
        location = {"name": "LoCaTiOn", "value": target}
        cases = [
            ("/", {"redirectURL": target}, 1),
            ("/", {"headers": [location]}, 1),
            ("/", {"redirectURL": target, "headers": [location]}, 1),
            ("/?state=canary", {"redirectURL": target}, 1),
            ("/", {"redirectURL": "/callback#fragment?code=canary"}, 0),
            ("/", {"redirectURL": ""}, 0),
        ]
        for url, response, expected in cases:
            with self.subTest(response_keys=list(response), url_has_query="?" in url):
                entry = {"request": {"url": url}, "response": response}
                path = self.input_file(json.dumps({"log": {"entries": [entry]}}).encode())
                result = self.run_tool(path)
                self.assertEqual(result.returncode, 0)
                self.assertNotIn("canary", result.stdout + result.stderr)
                self.assertEqual(json.loads(result.stdout)["query"], expected)
                summary = self.run_tool("--support-summary", path)
                self.assertEqual(summary.returncode, 0)
                self.assertNotIn("canary", summary.stdout + summary.stderr)
                self.assertIn(f"Entries with query parameters: {expected}", summary.stdout)

    def test_optional_fragment_counts(self):
        import json
        targets = ["/cb#access_token=canary", "/cb#code=canary", "/cb#id_token=canary",
                   "/cb#section", "/cb#/settings", "/cb#", "/cb?x=1", "/cb%23section"]
        entries = [{"request": {"url": "/"}, "response": {
            "redirectURL": target, "headers": [{"name": "Location", "value": target}]}}
            for target in targets]
        entries.extend([
            {"request": {"url": "/#canary"}, "response": {}},
            {"request": {"url": "/"}, "response": {"redirectURL": "/#canary"}},
            {"request": {"url": "/"}, "response": {
                "headers": [{"name": "LOCATION", "value": "/#canary"}]}},
        ])
        path = self.input_file(json.dumps({"log": {"entries": entries}}).encode())
        default = json.loads(self.run_tool(path).stdout)
        self.assertNotIn("fragment", default)
        self.assertEqual(default["query"], 1)
        result = self.run_tool("--include-fragments", path)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), dict(default, fragment=8))
        summary = self.run_tool("--support-summary", "--include-fragments", path)
        self.assertEqual(summary.returncode, 0)
        self.assertEqual(summary.stdout.splitlines()[-1], "Entries with URL fragments: 8")
        for output in (result, summary):
            self.assertNotIn("canary", output.stdout + output.stderr)

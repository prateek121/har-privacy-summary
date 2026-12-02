# HAR Privacy Summary

Before sharing a browser network capture, count the entries that contain common disclosure channels. This offline tool prints only fixed category names and aggregate counts. The original HAR stays on disk.

## Try it

Run `python3 tool.py examples/example.har`. The JSON output reports one entry with a query and one with a captured response body. Each category counts entries, so several matching headers on one entry count once. Empty recorded bodies still count. Cookie detection includes cookie arrays and standard Cookie and Set-Cookie headers.

## Limits

A HAR can also contain private information in hostnames, URL paths, custom headers and arbitrary extensions. A zero count cannot certify a capture for sharing. Review or redact the actual file separately. This tool reads the capture into memory and leaves it intact. Exit 0 indicates a completed summary and exit 2 indicates an input error.

Run the tests with `python3 -m unittest -v`. Only the Python 3 standard library is required.

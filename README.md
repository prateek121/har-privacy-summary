# HAR Privacy Summary

Prepare a count-only browser capture summary for a support ticket. A completed summary exits 0.

## Use in CI or automation

From the repository root, run the bundled example:

```sh
python3 tool.py --support-summary examples/example.har
```

Expected result:

```text
Total entries: 1
Entries with cookies: 0
Entries with authorization headers: 0
Entries with query parameters: 1
Entries with request bodies: 0
Entries with response bodies: 1
```

## Usage details

Before sharing a browser network capture, count the entries that contain common disclosure channels. This offline tool prints only fixed category names and aggregate counts. The original HAR stays on disk.

## Try it

Run `python3 tool.py examples/example.har`. The JSON output reports one entry with a query and one with a captured response body. Each category counts entries, so several matching headers on one entry count once. Empty recorded bodies still count. Cookie detection includes cookie arrays and standard Cookie and Set-Cookie headers.

The query count includes the request URL, the request’s `queryString` list and response redirects recorded in `redirectURL` or a `Location` header. A redirect can contain an [OAuth authorization code](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2) even when the capture ends before the browser follows it. Each entry counts once, even if both redirect fields contain the same URL. URL fragments are outside this count and may also contain private data.

## Prepare a support ticket

In Chrome DevTools, open the Network panel, reproduce the issue, and choose **Export HAR (sanitized)** in the toolbar. This export filters common credential headers. URLs, query parameters and bodies may still hold sensitive information. [Chrome DevTools export guide](https://developer.chrome.com/docs/devtools/network/reference/#save-as-har)

Summarize the exported file locally and paste the resulting six counts into your ticket:

```sh
python3 tool.py --support-summary capture.har
```

Run the command with `examples/example.har` to preview the format. A summary describes the capture and does not redact the original file.

## Reviewing login redirects

To include a seventh count for nonempty URL fragments, run the following command.

```sh
python3 tool.py --support-summary --include-fragments capture.har
```

The check counts each entry once across the request URL, response `redirectURL` and response `Location` headers. In JSON mode the optional key is `fragment`. [Some OAuth flows](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.1.2) put tokens after `#`. Ordinary page anchors and application routes also count. Review these entries locally before sharing a capture. The tool does not inspect the fragment for credentials or print its value.

## Combine browser and incident counts

A support team can describe an incident without attaching the browser capture or log. Try the synthetic login example from this checkout.

```sh
python3 tool.py --include-fragments examples/support-ticket.har
```

Expect two entries, one in each disclosure category. The host, query, redirect fragment, cookie, authorization value and bodies contain dummy private markers. None should appear in the JSON.

For a combined ticket draft, clone [Incident Log Redactor](https://github.com/prateek121/incident-log-redactor#prepare-a-support-ticket-from-a-log-and-a-har) alongside this repository in a new directory. Run this in Bash with Python 3.9+.

```bash
git clone https://github.com/prateek121/har-privacy-summary.git
git clone https://github.com/prateek121/incident-log-redactor.git
cd incident-log-redactor
set -o pipefail
review_dir=$(mktemp -d) || exit 2
python3 ../har-privacy-summary/tool.py --include-fragments ../har-privacy-summary/examples/support-ticket.har |
  python3 tool.py examples/support-ticket.log.txt "$review_dir/review.log" --har-summary -
```

The pipe carries seven numeric fields. The draft reports that two of four log lines changed and includes `human_review_required: true`. Review the counts before sharing. Keep the original files and `$review_dir/review.log` private. The review copy still contains a synthetic local-only marker. An invalid capture produces no draft.

## Limits

A HAR can also contain private information in hostnames, URL paths, custom headers and arbitrary extensions. A zero count cannot certify a capture for sharing. Review or redact the actual file separately. This tool reads the capture into memory and leaves it intact. Exit 0 indicates a completed summary and exit 2 indicates an input error.

Run the tests with `python3 -m unittest -v`. Only the Python 3 standard library is required.

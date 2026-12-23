"""Count potential disclosure channels in a local HAR file."""
import argparse
import json
import sys
from urllib.parse import urlsplit


def objects(parent, key):
    items = parent.get(key, [])
    if not isinstance(items, list) or any(not isinstance(i, dict) for i in items):
        raise ValueError
    return items


def summarize(document, *, include_fragments=False):
    entries = document["log"]["entries"]
    if not isinstance(entries, list):
        raise ValueError
    counts = dict.fromkeys(("entries", "cookies", "authorization", "query",
                            "request_body", "response_body"), 0)
    if include_fragments:
        counts["fragment"] = 0
    for entry in entries:
        request, response = entry["request"], entry["response"]
        if not isinstance(request["url"], str) or not isinstance(response.get("content", {}), dict):
            raise ValueError
        url = urlsplit(request["url"])
        parameters = objects(request, "queryString")
        response_headers = objects(response, "headers")
        headers = objects(request, "headers") + response_headers
        targets = [response.get("redirectURL", "")]
        targets.extend(h.get("value", "") for h in response_headers
                       if h["name"].lower() == "location")
        if not all(isinstance(target, str) for target in targets):
            raise ValueError
        redirect_query = any(urlsplit(target).query for target in targets)
        if include_fragments:
            counts["fragment"] += bool(url.fragment or any(urlsplit(t).fragment for t in targets))
        names = {item["name"].lower() for item in headers}
        cookies = objects(request, "cookies") + objects(response, "cookies")
        counts["entries"] += 1
        counts["cookies"] += bool(cookies or names & {"cookie", "set-cookie"})
        counts["authorization"] += bool(names & {"authorization", "proxy-authorization"})
        counts["query"] += bool(url.query or parameters or redirect_query)
        counts["request_body"] += "postData" in request
        counts["response_body"] += "text" in response.get("content", {})
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("har")
    parser.add_argument("--support-summary", action="store_true",
                        help="print a plain-text count summary for a support ticket")
    parser.add_argument("--include-fragments", action="store_true",
                        help="also count entries with nonempty URL fragments")
    args = parser.parse_args()
    try:
        with open(args.har, encoding="utf-8-sig") as source:
            result = summarize(json.load(source), include_fragments=args.include_fragments)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print("Cannot read or interpret HAR input.", file=sys.stderr)
        return 2
    if args.support_summary:
        labels = (("entries", "Total entries"), ("cookies", "Entries with cookies"),
                  ("authorization", "Entries with authorization headers"),
                  ("query", "Entries with query parameters"),
                  ("request_body", "Entries with request bodies"),
                  ("response_body", "Entries with response bodies"))
        if args.include_fragments:
            labels += (("fragment", "Entries with URL fragments"),)
        for key, label in labels:
            print(f"{label}: {result[key]}")
    else:
        print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

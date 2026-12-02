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


def summarize(document):
    entries = document["log"]["entries"]
    if not isinstance(entries, list):
        raise ValueError
    counts = dict.fromkeys(("entries", "cookies", "authorization", "query",
                            "request_body", "response_body"), 0)
    for entry in entries:
        request, response = entry["request"], entry["response"]
        url = urlsplit(request["url"])
        headers = objects(request, "headers") + objects(response, "headers")
        names = {item["name"].lower() for item in headers}
        cookies = objects(request, "cookies") + objects(response, "cookies")
        counts["entries"] += 1
        counts["cookies"] += bool(cookies or names & {"cookie", "set-cookie"})
        counts["authorization"] += bool(names & {"authorization", "proxy-authorization"})
        counts["query"] += bool(url.query or objects(request, "queryString"))
        counts["request_body"] += "postData" in request
        counts["response_body"] += "text" in response.get("content", {})
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("har")
    args = parser.parse_args()
    try:
        with open(args.har, encoding="utf-8-sig") as source:
            result = summarize(json.load(source))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print("Cannot read or interpret HAR input.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Thin, fail-closed Hermes transport. No approval credential or local policy."""
import json
import sys
import urllib.request


def main():
    try:
        payload = json.load(sys.stdin)
        payload["hook_event_name"] = "pre_tool_call"
        with open(sys.argv[1]) as stream:
            token = stream.read().strip()
        if not token:
            raise ValueError("missing token")
        request = urllib.request.Request("http://127.0.0.1:37243/hook", json.dumps(payload).encode(),
                                         {"Content-Type": "application/json", "Authorization": "Bearer " + token})
        with urllib.request.urlopen(request, timeout=220) as response:
            result = json.load(response)
        if result.get("action") not in ("allow", "block"):
            raise ValueError("invalid response")
        if result["action"] == "block" and not result.get("message"):
            raise ValueError("missing reason")
    except Exception:
        result = {"action": "block", "message": "Hermes approval bridge unreachable or invalid response"}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()

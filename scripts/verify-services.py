#!/usr/bin/env python3
"""Read-only live checks. Behavioral hook tests use a disposable service.

EXPECTED_BUILD_ID + VERIFY_ARTIFACT_MODE=full|cli|doc select updated artifacts.
CLI-only delivery does not require an unchanged server/MCP to share its build.
"""
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
HOSTS = ("codex", "antigravity", "opencode")


def env_values(path):
    values = {}
    for line in path.read_text().splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            values[key.strip()] = value.strip().strip("\"'")
    return values


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=45, **kwargs).stdout


def request(base, path, token=None, payload=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, headers=headers,
        data=json.dumps(payload).encode() if payload is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, {}


def commands(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "command" and isinstance(item, str):
                yield item
            else:
                yield from commands(item)
    elif isinstance(value, list):
        for item in value:
            yield from commands(item)


def check_hook_file(path, host, cli):
    relevant = [c for c in commands(json.loads(path.read_text())) if f"hook-http {host} " in c]
    if len(relevant) != 5 or len(set(relevant)) != 5:
        raise RuntimeError(f"{host}: expected five unique hooks, got {len(relevant)}")
    if not all(str(cli) in c and "--endpoint http://127.0.0.1:37241" in c for c in relevant):
        raise RuntimeError(f"{host}: unexpected executable or endpoint")


def check_codex_hook_activation(entry, hooks_path):
    hooks = [h for h in entry.get("hooks", [])
             if h.get("sourcePath") == str(hooks_path)
             and "hook-http codex " in h.get("command", "")]
    expected = {"userPromptSubmit", "preToolUse", "postToolUse", "subagentStop", "stop"}
    if len(hooks) != 5 or {h.get("eventName") for h in hooks} != expected:
        raise RuntimeError("codex: runtime did not load the five installed hooks")
    untrusted = [h["eventName"] for h in hooks if h.get("trustStatus") != "trusted"]
    if untrusted:
        raise RuntimeError("codex: installed hooks need trust review: "
                           + ", ".join(sorted(untrusted)))
    disabled = sorted(h["eventName"] for h in hooks if not h.get("enabled"))
    return {"trusted": len(hooks), "enabled": len(hooks) - len(disabled), "disabled": disabled}


def find_codex_executable():
    executable = shutil.which("codex")
    if executable:
        return executable
    bundled = "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
    if os.path.isfile(bundled) and os.access(bundled, os.X_OK):
        return bundled
    return None


def codex_hook_entry(cwd):
    """Read effective hook state without starting a chat or trusting anything."""
    executable = find_codex_executable()
    if not executable:
        raise RuntimeError("codex: CLI unavailable; hook activation could not be verified")
    process = subprocess.Popen([executable, "app-server", "--stdio"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, bufsize=1)
    replies = queue.Queue()

    def read_replies():
        for line in process.stdout:
            try:
                replies.put(json.loads(line))
            except ValueError:
                pass

    reader = threading.Thread(target=read_replies, daemon=True)
    reader.start()

    def send(value):
        process.stdin.write(json.dumps(value) + "\n")
        process.stdin.flush()

    def call(identifier, method, params):
        send({"id": identifier, "method": method, "params": params})
        deadline = time.monotonic() + 20
        while True:
            try:
                reply = replies.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                raise RuntimeError("codex: hook-state inspection timed out") from None
            if reply.get("id") == identifier:
                if "error" in reply:
                    raise RuntimeError("codex: hook-state inspection failed")
                return reply.get("result", {})

    try:
        call(1, "initialize", {"clientInfo": {"name": "memory-delivery-check", "version": "1"},
            "capabilities": {"experimentalApi": True, "requestAttestation": False}})
        send({"method": "initialized"})
        data = call(2, "hooks/list", {"cwds": [str(cwd)]}).get("data", [])
        if len(data) != 1 or data[0].get("errors"):
            raise RuntimeError("codex: hook-state inspection returned errors")
        return data[0]
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
        process.stdin.close()
        reader.join(timeout=3)
        process.stdout.close()


def verify_builds(versions, expected, mode):
    required = ("cli", "mcp", "server") if mode == "full" else ("cli",) if mode == "cli" else ()
    for name in required:
        if expected and versions[name] != expected:
            raise RuntimeError(f"{name} build {versions[name]!r} differs from expected {expected!r}")


def main():
    cli = ROOT / "target/release/agent-hook-cli"
    mcp = ROOT / "target/release/memory-mcp"
    token = env_values(ROOT / ".env").get("MEMORY_API_TOKEN", "")
    if not token:
        raise RuntimeError("MEMORY_API_TOKEN is missing")
    base = "http://127.0.0.1:37241"
    status, health = request(base, "/healthz")
    if status != 200:
        raise RuntimeError("memory-server health check failed")
    versions = {"cli": run(str(cli), "--version").strip().split()[-1],
                "mcp": run(str(mcp), "--version").strip().split()[-1],
                "server": health.get("build_id", "")}
    verify_builds(versions, os.environ.get("EXPECTED_BUILD_ID", ""),
                  os.environ.get("VERIFY_ARTIFACT_MODE", "full"))
    payload = {"query": "verification probe", "limit": 1}
    if request(base, "/search", payload=payload)[0] != 401:
        raise RuntimeError("unauthenticated search should return 401")
    if request(base, "/search", token, payload)[0] != 200:
        raise RuntimeError("authenticated search failed")
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "delivery-check", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "memory_search", "arguments": payload}},
    ]
    output = run(str(mcp), input="".join(json.dumps(m) + "\n" for m in messages),
                 env={**os.environ, "MEMORY_API_URL": base, "MEMORY_API_TOKEN": token})
    replies = {r.get("id"): r for r in (json.loads(line) for line in output.splitlines() if line.strip())}
    if replies.get(1, {}).get("result", {}).get("serverInfo", {}).get("version") != versions["mcp"]:
        raise RuntimeError("MCP initialize does not report the executable build")
    names = {t["name"] for t in replies.get(2, {}).get("result", {}).get("tools", [])}
    if names != {"memory_search", "memory_add", "memory_consolidate"}:
        raise RuntimeError(f"MCP tool list mismatch: {sorted(names)}")
    result = replies.get(3, {}).get("result", {})
    if not result or result.get("isError") or "matches for" not in json.dumps(result):
        raise RuntimeError("MCP memory_search failed")
    with tempfile.TemporaryDirectory(prefix="memory-install-check-") as directory:
        temp = Path(directory)
        for host in HOSTS:
            args = [str(cli), "install", host, "--endpoint", base]
            args += ["--plugin-dir", str(temp / "plugins")] if host == "opencode" else ["--hooks", str(temp / f"{host}.json"), "--command-prefix", str(cli)]
            run(*args)
            if host != "opencode":
                check_hook_file(temp / f"{host}.json", host, cli)
        if "/opencode/" not in (temp / "plugins/universal-hooks.ts").read_text():
            raise RuntimeError("OpenCode plugin route is missing")
    home = Path.home()
    check_hook_file(home / ".codex/hooks.json", "codex", cli)
    codex_hooks = check_codex_hook_activation(codex_hook_entry(ROOT), home / ".codex/hooks.json")
    check_hook_file(home / ".gemini/config/hooks.json", "antigravity", cli)
    plugin = (home / ".config/opencode/plugins/universal-hooks.ts").read_text()
    if base not in plugin or "/opencode/" not in plugin:
        raise RuntimeError("installed OpenCode plugin points to an unexpected service")
    print(json.dumps({"verified": True, "builds": versions, "clients": HOSTS,
                      "codex_hooks": codex_hooks,
                      "checks": ["health", "authenticated recall", "MCP initialize/list/search", "isolated installers", "installed hooks", "Codex runtime hook activation and trust"]}))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never print subprocess output or payloads containing personal data.
        print("Verification failed: " + (str(error) if isinstance(error, RuntimeError) else type(error).__name__))
        raise SystemExit(1)

#!/usr/bin/env python3
"""Root-only Hermes bridge cutover with private rollback snapshots.

Run with the system Python (PyYAML required). Never print credential values.
This installer targets the currently deployed Hermes policy service only;
it does not deploy or modify the shared Rust code, memory service or Qdrant.
"""
import argparse
import datetime
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import subprocess
import time
import urllib.request

import yaml
from telegram_transport import patch_sender, patch_adapter

HERMES_ENV = Path("/home/hermes/.hermes/.env")
HERMES_CONFIG = Path("/home/hermes/.hermes/config.yaml")
POLICY_ENV = Path("/opt/hermes-guard/hermes-guard.env")
OLD_HOOK_TOKEN = Path("/etc/hermes-guard/hook.token")
ROOT = Path("/opt/hermes-approval-bridge")
PRIVATE_CONFIG = Path("/etc/hermes-approval-bridge/config.json")
CLIENT_TOKEN = Path("/etc/hermes-approval-bridge/hook.token")
UNIT = Path("/etc/systemd/system/hermes-approval-bridge.service")
SNAPSHOTS = Path("/var/lib/hermes-approval-bridge/backups")
STATE = Path("/var/lib/hermes-approval-bridge/state")
HERMES_PACKAGE = Path("/opt/hermes-gateway/venv/lib/python3.11/site-packages")
TG_SENDER = HERMES_PACKAGE / "tools/send_message_tool.py"
TG_ADAPTER = HERMES_PACKAGE / "plugins/platforms/telegram/adapter.py"
RELEASE_FILES = ("approval_queue.py", "bridge.py", "hook_client.py", "install.py",
                 "telegram_transport.py", "README.md")


def transport_changes():
    return {TG_SENDER: patch_sender(TG_SENDER.read_text()),
            TG_ADAPTER: patch_adapter(TG_ADAPTER.read_text())}


def apply_transport(changes):
    for path, text in changes.items():
        if path.read_text() != text:
            state = path.stat()
            write_private(path, text, state.st_mode & 0o777, state.st_uid, state.st_gid)


def env_values(text):
    values = {}
    for line in text.splitlines():
        match = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", line)
        if match:
            value = match[2]
            if value[:1] in ("'", '"') and value[-1:] == value[:1]:
                value = value[1:-1]
            values[match[1]] = value
    return values


def replace_env(text, updates):
    remaining = dict(updates)
    lines = []
    for line in text.splitlines():
        match = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        if match and match[1] in updates:
            if match[1] in remaining:
                lines.append(match[1] + "=" + remaining.pop(match[1]))
            # Remove duplicate definitions of this same credential.
        else:
            lines.append(line)
    lines.extend(key + "=" + value for key, value in remaining.items())
    return "\n".join(lines) + "\n"


def write_private(path, content, mode, uid, gid):
    temporary = path.with_name(path.name + ".new")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, uid, gid)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True, stdout=subprocess.DEVNULL)


def create_release_directory(path):
    """Keep bridge releases traversable even when called with a private umask."""
    path.mkdir(mode=0o755)
    os.chmod(path, 0o755)


def snapshot(paths):
    SNAPSHOTS.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(SNAPSHOTS, 0o700)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = SNAPSHOTS / (stamp + "-" + secrets.token_hex(3))
    folder.mkdir(mode=0o700)
    records = []
    for index, path in enumerate(paths):
        record = {"path": str(path), "exists": path.exists()}
        if path.exists():
            st = path.stat()
            record.update(uid=st.st_uid, gid=st.st_gid, mode=st.st_mode & 0o777, copy=str(index))
            shutil.copyfile(path, folder / str(index))
            os.chmod(folder / str(index), 0o600)
        records.append(record)
    (folder / "manifest.json").write_text(json.dumps(records))
    os.chmod(folder / "manifest.json", 0o600)
    bridge_active = subprocess.run(["systemctl", "is-active", "--quiet", UNIT.name]).returncode == 0
    (folder / "service_state.json").write_text(json.dumps({"bridge_active": bridge_active}))
    return folder


def restore(folder):
    current_policy = policy_service()
    systemctl("stop", "hermes-gateway.service")
    subprocess.run(["systemctl", "stop", current_policy], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["systemctl", "disable", "--now", "hermes-approval-bridge.service"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for record in json.loads((folder / "manifest.json").read_text()):
        path = Path(record["path"])
        if record["exists"]:
            write_private(path, (folder / record["copy"]).read_text(), record["mode"], record["uid"], record["gid"])
        else:
            path.unlink(missing_ok=True)
    systemctl("daemon-reload")
    restored_policy = policy_service()
    systemctl("restart", restored_policy)
    release_record = folder / "release.json"
    if release_record.exists():
        old_current = json.loads(release_record.read_text()).get("old_current")
        if old_current:
            (ROOT / "current.new").symlink_to(old_current)
            os.replace(ROOT / "current.new", ROOT / "current")
    state = folder / "service_state.json"
    if state.exists() and json.loads(state.read_text()).get("bridge_active"):
        systemctl("enable", "--now", UNIT.name)
    systemctl("start", "hermes-gateway.service")


def policy_service():
    if PRIVATE_CONFIG.exists():
        return json.loads(PRIVATE_CONFIG.read_text()).get("policy_service", "hermes-guard.service")
    return "hermes-guard.service"


def inspect_configuration():
    hermes_text = HERMES_ENV.read_text()
    config = yaml.safe_load(HERMES_CONFIG.read_text())
    policy_text = POLICY_ENV.read_text()
    env = env_values(hermes_text)
    policy_env = env_values(policy_text)
    tg_config = config.get("telegram", {})
    if not isinstance(tg_config, dict):
        tg_config = {}
    owner_values = env.get("TELEGRAM_ALLOWED_USERS") or tg_config.get("allow_from")
    if isinstance(owner_values, list):
        owners = [str(value) for value in owner_values]
    else:
        owners = [value.strip() for value in str(owner_values or "").split(",") if value.strip()]
    if len(owners) != 1 or not owners[0].isdigit() or int(owners[0]) <= 0:
        raise RuntimeError("exactly one numeric Telegram owner must already be configured")
    real_token = env.get("TELEGRAM_BOT_TOKEN")
    hook_token = policy_env.get("HERMES_GUARD_TOKEN")
    approve_token = policy_env.get("HERMES_GUARD_APPROVE_TOKEN")
    if not all((real_token, hook_token, approve_token)) or hook_token == approve_token:
        raise RuntimeError("existing Telegram and independent policy approval credentials are required")
    if tg_config.get("enabled") is False or env.get("TELEGRAM_WEBHOOK_URL"):
        raise RuntimeError("disabled Telegram or webhook deployment requires a separate reviewed cutover")
    # Restrict the automated migration to the exact existing external hook.
    hooks = config.get("hooks", {}).get("pre_tool_call", [])
    targets = [entry for entry in hooks if isinstance(entry, dict) and
               "/opt/hermes-guard/bin/hermes-guard hook" in entry.get("command", "")]
    if len(targets) != 1:
        raise RuntimeError("expected exactly one deployed Hermes policy hook")
    return hermes_text, config, policy_text, real_token, approve_token, int(owners[0]), targets[0]


def install(source):
    transport = transport_changes()
    hermes_text, config, policy_text, real_token, approve_token, owner, hook = inspect_configuration()
    bridge_user = pwd.getpwnam("hermes-guard")
    hermes_user = pwd.getpwnam("hermes")
    # Revoke old direct hook access; Hermes may only use its bridge credential.
    backend_token = secrets.token_hex(32)
    client_token = secrets.token_hex(32)
    new_approve_token = secrets.token_hex(32)
    proxy_token = "123456789:" + secrets.token_urlsafe(32)
    hermes_new = replace_env(hermes_text, {"TELEGRAM_BOT_TOKEN": proxy_token})
    if real_token in hermes_new:
        raise RuntimeError("real Telegram token also occurs in another Hermes env setting; review required")
    if approve_token in hermes_new:
        raise RuntimeError("approval credential is present in Hermes env; review required")
    tg = config.setdefault("telegram", {})
    tg.setdefault("extra", {}).update(base_url="http://127.0.0.1:37243/bot",
                                     base_file_url="http://127.0.0.1:37243/file/bot")
    # Gateway token from YAML must not override the dummy credential.
    if "token" in tg:
        tg["token"] = proxy_token
    for location in (config.get("platforms", {}), config.get("gateway", {}).get("platforms", {})):
        block = location.get("telegram") if isinstance(location, dict) else None
        if isinstance(block, dict) and "token" in block:
            block["token"] = proxy_token
    hook.update(command="/usr/bin/python3 /opt/hermes-approval-bridge/current/hook_client.py " + str(CLIENT_TOKEN),
                timeout=240)
    config_new = yaml.safe_dump(config, allow_unicode=True, sort_keys=False)
    if real_token in config_new:
        raise RuntimeError("real Telegram token remains in Hermes YAML; review required")
    if approve_token in config_new:
        raise RuntimeError("approval credential is present in Hermes YAML; review required")
    private = {"owner_id": owner, "approval_chat_id": owner, "telegram_token": real_token,
               "gateway_proxy_token": proxy_token, "bridge_hook_token": client_token,
               "policy_endpoint": "http://127.0.0.1:37242", "policy_hook_path": "/hook",
               "policy_hook_token": backend_token, "policy_approve_token": new_approve_token,
               "approval_ttl_seconds": 180, "port": 37243,
               "update_spool": str(STATE / "updates.sqlite3")}
    for path in (ROOT, PRIVATE_CONFIG.parent):
        path.mkdir(parents=True, exist_ok=True, mode=0o755)
        os.chown(path, 0, 0)
    paths = [HERMES_ENV, HERMES_CONFIG, POLICY_ENV, OLD_HOOK_TOKEN, PRIVATE_CONFIG, CLIENT_TOKEN, UNIT,
             TG_SENDER, TG_ADAPTER]
    gateway_json = Path("/home/hermes/.hermes/gateway.json")
    gateway_json_new = None
    if gateway_json.exists():
        obj = json.loads(gateway_json.read_text())
        tg_block = obj.get("platforms", {}).get("telegram", {})
        if tg_block.get("token"):
            tg_block["token"] = proxy_token
        gateway_json_new = json.dumps(obj, indent=2)
        if real_token in gateway_json_new:
            raise RuntimeError("real Telegram token remains in gateway.json; review required")
        if approve_token in gateway_json_new:
            raise RuntimeError("approval credential is present in gateway.json; review required")
        paths.append(gateway_json)
    backup = snapshot(paths)
    os.chown(SNAPSHOTS.parent, 0, bridge_user.pw_gid)
    os.chmod(SNAPSHOTS.parent, 0o750)
    STATE.mkdir(mode=0o700, exist_ok=True)
    os.chown(STATE, bridge_user.pw_uid, bridge_user.pw_gid)
    release = ROOT / ("release-" + backup.name)
    create_release_directory(release)
    for filename in RELEASE_FILES:
        shutil.copyfile(source / filename, release / filename)
        os.chmod(release / filename, 0o644)
    old_current = os.readlink(ROOT / "current") if (ROOT / "current").is_symlink() else None
    (backup / "release.json").write_text(json.dumps({"release": str(release), "old_current": old_current}))
    try:
        systemctl("stop", "hermes-gateway.service")
        apply_transport(transport)
        (ROOT / "current.new").symlink_to(release)
        os.replace(ROOT / "current.new", ROOT / "current")
        write_private(PRIVATE_CONFIG, json.dumps(private), 0o640, 0, bridge_user.pw_gid)
        write_private(CLIENT_TOKEN, client_token + "\n", 0o640, 0, hermes_user.pw_gid)
        write_private(HERMES_ENV, hermes_new, 0o600, hermes_user.pw_uid, hermes_user.pw_gid)
        st = HERMES_CONFIG.stat()
        write_private(HERMES_CONFIG, config_new, st.st_mode & 0o777, st.st_uid, st.st_gid)
        write_private(POLICY_ENV, replace_env(policy_text, {"HERMES_GUARD_TOKEN": backend_token,
                                                         "HERMES_GUARD_APPROVE_TOKEN": new_approve_token}),
                      0o640, 0, bridge_user.pw_gid)
        if OLD_HOOK_TOKEN.exists():
            write_private(OLD_HOOK_TOKEN, backend_token + "\n", 0o600, 0, 0)
        if gateway_json_new is not None:
            st = gateway_json.stat()
            write_private(gateway_json, gateway_json_new, st.st_mode & 0o777, st.st_uid, st.st_gid)
        write_private(UNIT, (source / UNIT.name).read_text(), 0o644, 0, 0)
        systemctl("daemon-reload")
        systemctl("restart", "hermes-guard.service")
        systemctl("enable", "--now", UNIT.name)
        ready = False
        poll_error = None
        for _ in range(40):
            try:
                with urllib.request.urlopen("http://127.0.0.1:37243/healthz", timeout=2) as response:
                    health = json.load(response)
                    ready = health.get("telegram_polling") is True
                    poll_error = health.get("poll_error")
            except Exception:
                pass
            if ready:
                break
            time.sleep(1)
        if not ready:
            raise RuntimeError("trusted Telegram poller did not become ready: " + str(poll_error))
        systemctl("start", "hermes-gateway.service")
        time.sleep(3)
        systemctl("is-active", "--quiet", "hermes-gateway.service", UNIT.name)
        print(json.dumps({"installed": True, "owner_id": owner, "rollback_snapshot": str(backup)}))
    except Exception as error:
        restore(backup)
        print("Cutover failed and configuration was restored; private snapshot retained.")
        reason = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        raise RuntimeError("Hermes bridge cutover failed: " + reason) from None


def upgrade(source):
    """Update only the dedicated bridge release; preserve policy credentials."""
    bridge_user = pwd.getpwnam("hermes-guard")
    config = json.loads(PRIVATE_CONFIG.read_text())
    spool_path = STATE / "updates.sqlite3"
    if config.get("update_spool") != str(spool_path) or not spool_path.is_file():
        raise RuntimeError("previous bridge must already have a durable update spool; automatic upgrade unavailable")
    old_current = os.readlink(ROOT / "current")
    transport = transport_changes()
    backup = snapshot([PRIVATE_CONFIG, UNIT, TG_SENDER, TG_ADAPTER])
    os.chown(SNAPSHOTS.parent, 0, bridge_user.pw_gid)
    os.chmod(SNAPSHOTS.parent, 0o750)
    STATE.mkdir(mode=0o700, exist_ok=True)
    os.chown(STATE, bridge_user.pw_uid, bridge_user.pw_gid)
    release = ROOT / ("release-" + backup.name)
    create_release_directory(release)
    for name in RELEASE_FILES:
        shutil.copyfile(source / name, release / name)
        os.chmod(release / name, 0o644)
    (backup / "release.json").write_text(json.dumps({"release": str(release), "old_current": old_current}))
    try:
        systemctl("stop", "hermes-gateway.service")
        systemctl("stop", UNIT.name)
        apply_transport(transport)
        # Both releases use the same durable queue/cursor. Do not copy a capped
        # API response or rewind the upstream cursor during a release handoff.
        config["update_spool"] = str(spool_path)
        write_private(PRIVATE_CONFIG, json.dumps(config), 0o640, 0, bridge_user.pw_gid)
        write_private(UNIT, (source / UNIT.name).read_text(), 0o644, 0, 0)
        (ROOT / "current.new").symlink_to(release)
        os.replace(ROOT / "current.new", ROOT / "current")
        systemctl("daemon-reload")
        systemctl("start", UNIT.name)
        ready = False
        for _ in range(20):
            try:
                with urllib.request.urlopen("http://127.0.0.1:37243/healthz", timeout=2) as response:
                    ready = json.load(response).get("telegram_polling") is True
            except Exception:
                pass
            if ready:
                break
            time.sleep(1)
        if not ready:
            raise RuntimeError("updated bridge did not become ready")
        systemctl("start", "hermes-gateway.service")
        print(json.dumps({"upgraded": True, "rollback_snapshot": str(backup)}))
    except Exception:
        restore(backup)
        raise RuntimeError("bridge upgrade failed; previous release restored") from None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--upgrade", action="store_true")
    parser.add_argument("--rollback", type=Path)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("root is required")
    try:
        if args.rollback:
            folder = args.rollback.resolve(strict=True)
            if not folder.is_relative_to(SNAPSHOTS.resolve()):
                raise RuntimeError("rollback must use a private bridge snapshot")
            restore(folder)
            print("Configuration and previous service state restored.")
        elif args.upgrade:
            upgrade(args.source.resolve(strict=True))
        elif args.check:
            values = inspect_configuration()
            print(json.dumps({"owner_id": values[5], "independent_approval_configured": True}))
        else:
            install(args.source.resolve(strict=True))
    except Exception as error:
        # Explicit error messages contain descriptions, not env data or URLs.
        print("Hermes bridge installation failed: " + str(error) if isinstance(error, RuntimeError)
              else "Hermes bridge installation failed during preflight or file operations")
        raise SystemExit(1)


if __name__ == "__main__":
    main()

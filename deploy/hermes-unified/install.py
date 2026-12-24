#!/usr/bin/env python3
"""Hermes-only unified CLI cutover, preserving the deployed TG approval bridge.

Credentials and recovery snapshots stay on the server. No memory/Qdrant service
or other host is restarted. Unknown tools no longer pass through a separate
validator. This script is run only after the committed binary passed tests.
"""
import argparse
import datetime
import json
import importlib.util
import os
from pathlib import Path
import pwd
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request

BRIDGE = Path("/opt/hermes-approval-bridge/current")
sys.path.insert(0, str(BRIDGE))
candidate = Path(__file__).with_name("bridge_install.py")
if not candidate.exists():
    candidate = Path(__file__).resolve().parent.parent / "hermes-bridge/install.py"
sys.path.insert(0, str(candidate.parent))
spec = importlib.util.spec_from_file_location("tg_install", candidate)
tg_install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tg_install)

ROOT = Path("/opt/agent-hook-policy")
ENV = Path("/etc/agent-hook-policy/hermes.env")
UNIT = Path("/etc/systemd/system/agent-hook-policy.service")
SKILLS = Path("/home/hermes/.hermes/skills")
NATIVE_CONFIG = Path("/opt/hermes-gateway/venv/lib/python3.11/site-packages/hermes_cli/config.py")
SKILL_DROPIN = Path("/etc/systemd/system/hermes-gateway.service.d/30-policy-skill-access.conf")


def install_skill_access(source, release):
    tg_install.write_private(release/"skill_access.py", (source/"skill_access.py").read_text(), 0o644, 0, 0)
    subprocess.run(["/usr/bin/python3", str(release/"skill_access.py")], check=True)
    SKILL_DROPIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tg_install.write_private(SKILL_DROPIN,
        "[Service]\nExecStartPre=+/usr/bin/python3 /opt/agent-hook-policy/current/skill_access.py\n",
        0o644, 0, 0)


def service(*args):
    tg_install.systemctl(*args)


def create_release_directory(path):
    """Keep managed releases accessible when deployment uses a private umask."""
    path.mkdir(mode=0o755)
    os.chmod(path, 0o755)


def wait_health(url, expected, build_id=None):
    for _ in range(30):
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                health = json.load(response)
                if health.get("service") == expected and (build_id is None or health.get("buildId") == build_id):
                    return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError("policy backend did not become ready")


UPGRADE_SERVICES = ("hermes-gateway.service", "hermes-approval-bridge.service", "agent-hook-policy.service")


def _switch_release(release):
    pending = ROOT / "current.new"
    pending.unlink(missing_ok=True)
    pending.symlink_to(release)
    os.replace(pending, ROOT / "current")


def _start_previous_services(active, build_id=None):
    if active["agent-hook-policy.service"]:
        service("start", "agent-hook-policy.service")
        wait_health("http://127.0.0.1:37242/healthz", "agent-hookd-policy", build_id)
    if active["hermes-approval-bridge.service"]:
        service("start", "hermes-approval-bridge.service")
        wait_bridge()
    if active["hermes-gateway.service"]:
        service("start", "hermes-gateway.service")
    for unit, enabled in active.items():
        if enabled:
            service("is-active", "--quiet", unit)


def rollback_upgrade(folder):
    folder = folder.resolve(strict=True)
    if folder.parent != (ROOT / "snapshots").resolve():
        raise RuntimeError("rollback must use a policy upgrade snapshot")
    record = json.loads((folder / "upgrade.json").read_text())
    previous = Path(record["old_current"]).resolve(strict=True)
    if previous.parent != ROOT.resolve() or not (previous / "agent-hook-cli").is_file():
        raise RuntimeError("previous policy release is unavailable")
    for unit in UPGRADE_SERVICES:
        service("stop", unit)
    _switch_release(previous)
    _start_previous_services(record["active"], record["old_build"])


def upgrade(source):
    """Upgrade an already unified host without rewriting credentials or migration patches."""
    if tg_install.policy_service() != UNIT.name:
        raise RuntimeError("upgrade requires an already unified policy backend")
    config = json.loads(tg_install.PRIVATE_CONFIG.read_text())
    if config.get("policy_hook_path") != "/hermes/pre-tool":
        raise RuntimeError("unexpected unified bridge route")
    previous = (ROOT / "current").resolve(strict=True)
    if previous.parent != ROOT.resolve() or not previous.name.startswith("release-"):
        raise RuntimeError("current policy must point to a managed release")
    for name in ("agent-hook-cli", "skill_access.py", "install.py"):
        if not (source / name).is_file():
            raise RuntimeError("upgrade source is missing " + name)
    def version(path):
        return subprocess.run([str(path), "--version"], check=True, capture_output=True,
                              text=True, timeout=10).stdout.strip().split()[-1]
    build = version(source / "agent-hook-cli")
    old_build = version(previous / "agent-hook-cli")
    active = {unit: subprocess.run(["systemctl", "is-active", "--quiet", unit],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
              for unit in UPGRADE_SERVICES}
    if not active[UNIT.name]:
        raise RuntimeError("policy service must be healthy before upgrade")
    wait_health("http://127.0.0.1:37242/healthz", "agent-hookd-policy", old_build)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    snapshots = ROOT / "snapshots"
    snapshots.mkdir(mode=0o700, exist_ok=True)
    backup = snapshots / stamp
    backup.mkdir(mode=0o700)
    release = ROOT / ("release-" + stamp)
    create_release_directory(release)
    for name in ("agent-hook-cli", "skill_access.py", "install.py"):
        shutil.copyfile(source / name, release / name)
        os.chmod(release / name, 0o755 if name == "agent-hook-cli" else 0o644)
    shutil.copyfile(candidate, release / "bridge_install.py")
    (backup / "upgrade.json").write_text(json.dumps({"old_current": str(previous),
        "new_current": str(release), "old_build": old_build, "new_build": build, "active": active}))
    try:
        for unit in UPGRADE_SERVICES:
            if active[unit]:
                service("stop", unit)
        _switch_release(release)
        _start_previous_services(active, build)
    except Exception:
        try:
            rollback_upgrade(backup)
        except Exception:
            raise RuntimeError("policy upgrade failed; automatic rollback also failed; inspect the retained snapshot") from None
        raise RuntimeError("policy upgrade failed; previous release restored") from None
    print(json.dumps({"upgraded": True, "build_id": build, "release": str(release),
                      "rollback_snapshot": str(backup)}))


def wait_bridge():
    for _ in range(30):
        try:
            with urllib.request.urlopen("http://127.0.0.1:37243/healthz", timeout=2) as response:
                if json.load(response).get("telegram_polling"):
                    return
        except (OSError, ValueError):
            pass
        time.sleep(1)
    raise RuntimeError("TG polling did not become ready")


def skill_directory_modes():
    # Backend requires directory traversal/stat, not credential-file read.
    paths = [SKILLS.parent]
    if SKILLS.is_dir():
        paths.extend([SKILLS, *(p for p in SKILLS.rglob("*") if p.is_dir() and not p.is_symlink())])
    return [{"path": str(p), "mode": p.stat().st_mode & 0o777} for p in paths]


def _restore_failed_cutover(folder):
    service("stop", "hermes-gateway.service")
    subprocess.run(["systemctl", "disable", "--now", UNIT.name], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tg_install.restore(folder)
    service("enable", tg_install.policy_service())
    record = folder / "unified.json"
    if record.exists():
        data = json.loads(record.read_text())
        for item in data["directory_modes"]:
            p = Path(item["path"])
            if p.is_dir() and not p.is_symlink():
                os.chmod(p, item["mode"])
        old = data.get("old_current")
        if old:
            (ROOT/"current.new").symlink_to(old)
            os.replace(ROOT/"current.new", ROOT/"current")
        else:
            (ROOT/"current").unlink(missing_ok=True)


def cutover(source):
    config = json.loads(tg_install.PRIVATE_CONFIG.read_text())
    if tg_install.policy_service() != "hermes-guard.service":
        raise RuntimeError("expected original backend; use a reviewed upgrade for subsequent releases")
    if config.get("policy_hook_path") != "/hook":
        raise RuntimeError("unexpected bridge backend route")
    binary = source/"agent-hook-cli"
    if not binary.is_file():
        raise RuntimeError("tested ARM64 agent-hook-cli binary is required")
    guard = pwd.getpwnam("hermes-guard")
    hermes = pwd.getpwnam("hermes")
    import yaml
    gateway = yaml.safe_load(tg_install.HERMES_CONFIG.read_text())
    hooks = gateway.get("hooks", {}).get("pre_tool_call", [])
    targets = [h for h in hooks if isinstance(h, dict) and
               "/opt/hermes-approval-bridge/current/hook_client.py" in h.get("command", "")]
    if len(targets) != 1:
        raise RuntimeError("expected exactly one deployed TG bridge hook")
    targets[0].update(command="/opt/agent-hook-policy/current/agent-hook-cli hook-http hermes pre-tool "
                     "--endpoint http://127.0.0.1:37243 --token-file /etc/hermes-approval-bridge/hook.token --timeout-ms 220000",
                     timeout=240)
    policy_text = tg_install.POLICY_ENV.read_text()
    if tg_install.env_values(policy_text).get("AGENT_HOOKD_HOST_HOME") != "/home/hermes":
        raise RuntimeError("trusted backend host home must match Hermes")
    # Preserve configured Jev/risk settings; only runtime auth names and paths change.
    policy_text = "\n".join(line for line in policy_text.splitlines()
                            if not line.startswith(("HERMES_GUARD_TOKEN=", "HERMES_GUARD_APPROVE_TOKEN="))) + "\n"
    policy_text = tg_install.replace_env(policy_text, {
        "AGENT_HOOKD_API_TOKEN": config["policy_hook_token"],
        "AGENT_HOOKD_APPROVE_TOKEN": config["policy_approve_token"],
        "AGENT_HOOKD_HERMES_HOME": "/home/hermes/.hermes",
        "AGENT_HOOKD_RISK_AUDIT_DIR": "/var/log/agent-hook-policy"})
    directories = skill_directory_modes()
    changed = [tg_install.PRIVATE_CONFIG, tg_install.HERMES_CONFIG, ENV, UNIT,
               tg_install.UNIT, BRIDGE/"bridge.py", BRIDGE/"install.py", NATIVE_CONFIG, SKILL_DROPIN]
    backup = tg_install.snapshot(changed)
    ROOT.mkdir(mode=0o755, exist_ok=True)
    ENV.parent.mkdir(mode=0o755, exist_ok=True)
    release = ROOT/("release-"+backup.name)
    create_release_directory(release)
    shutil.copyfile(binary, release/"agent-hook-cli")
    os.chmod(release/"agent-hook-cli", 0o755)
    shutil.copyfile(source/"install.py", release/"install.py")
    shutil.copyfile(source/"bridge_install.py", release/"bridge_install.py")
    old_current = os.readlink(ROOT/"current") if (ROOT/"current").is_symlink() else None
    (backup/"unified.json").write_text(json.dumps({"old_current": old_current, "directory_modes": directories}))
    audit = Path("/var/log/agent-hook-policy")
    audit.mkdir(mode=0o750, exist_ok=True)
    os.chown(audit, guard.pw_uid, guard.pw_gid)
    try:
        service("stop", "hermes-gateway.service")
        service("stop", "hermes-approval-bridge.service")
        service("stop", "hermes-guard.service")
        install_skill_access(source, release)
        for item in directories:
            p = Path(item["path"])
            if p.stat().st_gid != hermes.pw_gid:
                raise RuntimeError("skill directory requires separately reviewed group access")
            os.chmod(p, item["mode"] | (0o010 if p == SKILLS.parent else 0o050))
        tg_install.write_private(ENV, policy_text, 0o640, 0, guard.pw_gid)
        tg_install.write_private(UNIT, (source/UNIT.name).read_text(), 0o644, 0, 0)
        for name in ("bridge.py", "install.py"):
            staged_name = "bridge_install.py" if name == "install.py" else name
            tg_install.write_private(BRIDGE/name, (source/staged_name).read_text(), 0o644, 0, 0)
        tg_install.write_private(tg_install.UNIT, (source/tg_install.UNIT.name).read_text(), 0o644, 0, 0)
        config.update(policy_hook_path="/hermes/pre-tool", policy_service=UNIT.name)
        tg_install.write_private(tg_install.PRIVATE_CONFIG, json.dumps(config), 0o640, 0, guard.pw_gid)
        state = tg_install.HERMES_CONFIG.stat()
        tg_install.write_private(tg_install.HERMES_CONFIG, yaml.safe_dump(gateway, allow_unicode=True, sort_keys=False),
                                 state.st_mode & 0o777, state.st_uid, state.st_gid)
        (ROOT/"current.new").symlink_to(release)
        os.replace(ROOT/"current.new", ROOT/"current")
        service("daemon-reload")
        service("enable", "--now", UNIT.name)
        wait_health("http://127.0.0.1:37242/healthz", "agent-hookd-policy")
        service("start", "hermes-approval-bridge.service")
        wait_bridge()
        service("start", "hermes-gateway.service")
        service("is-active", "--quiet", UNIT.name, "hermes-gateway.service", "hermes-approval-bridge.service")
        service("disable", "hermes-guard.service")
        print(json.dumps({"deployed": True, "release": str(release), "rollback_snapshot": str(backup)}))
    except Exception:
        _restore_failed_cutover(backup)
        raise RuntimeError("unified cutover failed; original service and TG bridge restored") from None


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--upgrade", action="store_true")
    mode.add_argument("--rollback", type=Path)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("root is required")
    try:
        if args.rollback:
            rollback_upgrade(args.rollback)
            print("Previous policy release and service state restored.")
        elif args.upgrade:
            upgrade(args.source.resolve(strict=True))
        else:
            cutover(args.source.resolve(strict=True))
    except Exception as error:
        print(str(error) if isinstance(error, RuntimeError) else "unified deployment failed: "+type(error).__name__)
        raise SystemExit(1)


if __name__ == "__main__":
    main()

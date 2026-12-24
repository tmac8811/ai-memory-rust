import pathlib
import sys
import tempfile
import unittest
import json
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import install


class InstallTests(unittest.TestCase):
    def test_release_directory_remains_traversable_under_private_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            release = pathlib.Path(directory) / "release"
            previous = install.os.umask(0o077)
            try:
                install.create_release_directory(release)
            finally:
                install.os.umask(previous)
            self.assertEqual(release.stat().st_mode & 0o777, 0o755)

    def test_env_replace_preserves_unrelated_and_removes_duplicate(self):
        original = "# keep\nTELEGRAM_BOT_TOKEN=first\nOTHER=untouched\nexport TELEGRAM_BOT_TOKEN='second'\n"
        result = install.replace_env(original, {"TELEGRAM_BOT_TOKEN": "local-proxy"})
        self.assertEqual(result.count("TELEGRAM_BOT_TOKEN="), 1)
        self.assertIn("OTHER=untouched", result)
        self.assertIn("# keep", result)
        self.assertEqual(install.env_values(result)["TELEGRAM_BOT_TOKEN"], "local-proxy")

    def test_preflight_requires_existing_unique_owner_and_independent_credential(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            env = base / "env"
            config = base / "config.yaml"
            policy = base / "policy-env"
            env.write_text("TELEGRAM_BOT_TOKEN=fake\nTELEGRAM_ALLOWED_USERS=42\n")
            config.write_text("hooks:\n  pre_tool_call:\n    - command: /opt/hermes-guard/bin/hermes-guard hook --event pre_tool_call\n")
            policy.write_text("HERMES_GUARD_TOKEN=hook\nHERMES_GUARD_APPROVE_TOKEN=approval\n")
            with patch.multiple(install, HERMES_ENV=env, HERMES_CONFIG=config, POLICY_ENV=policy):
                self.assertEqual(install.inspect_configuration()[5], 42)
                env.write_text("TELEGRAM_BOT_TOKEN=fake\nTELEGRAM_ALLOWED_USERS=42,43\n")
                with self.assertRaisesRegex(RuntimeError, "exactly one"):
                    install.inspect_configuration()
                env.write_text("TELEGRAM_BOT_TOKEN=fake\nTELEGRAM_ALLOWED_USERS=42\n")
                policy.write_text("HERMES_GUARD_TOKEN=hook\n")
                with self.assertRaisesRegex(RuntimeError, "independent"):
                    install.inspect_configuration()

    def test_rollback_restarts_previous_bridge_before_gateway(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = pathlib.Path(directory)
            root = folder / "root"
            root.mkdir()
            old = root / "previous-release"
            old.mkdir()
            (folder/"manifest.json").write_text("[]")
            (folder/"release.json").write_text(json.dumps({"old_current": str(old)}))
            (folder/"service_state.json").write_text('{"bridge_active":true}')
            calls = []
            with patch.object(install, "ROOT", root), patch.object(install, "systemctl", side_effect=lambda *a: calls.append(a)), \
                 patch.object(install.subprocess, "run"):
                install.restore(folder)
            self.assertEqual((root/"current").resolve(), old.resolve())
            self.assertLess(calls.index(("enable", "--now", install.UNIT.name)),
                            calls.index(("start", "hermes-gateway.service")))


if __name__ == "__main__":
    unittest.main()

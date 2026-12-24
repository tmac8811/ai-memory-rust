import importlib.util
from contextlib import ExitStack
import io
import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('unified_install', Path(__file__).with_name('install.py'))
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)


class DeploymentTests(unittest.TestCase):
    def test_release_directory_remains_traversable_under_private_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / 'release'
            previous = install.os.umask(0o077)
            try:
                install.create_release_directory(release)
            finally:
                install.os.umask(previous)
            self.assertEqual(release.stat().st_mode & 0o777, 0o755)

    def upgrade_fixture(self, directory):
        root = Path(directory).resolve() / 'policy'
        root.mkdir()
        previous = root / 'release-old'
        previous.mkdir()
        (previous / 'agent-hook-cli').write_text('old-binary')
        (root / 'current').symlink_to(previous)
        source = Path(directory) / 'source'
        source.mkdir()
        for name in ('agent-hook-cli', 'skill_access.py', 'install.py'):
            (source / name).write_text('new-' + name)
        config = Path(directory) / 'private.json'
        config.write_text(json.dumps({'policy_hook_path': '/hermes/pre-tool', 'private': 'preserve'}))
        return root, previous, source, config

    def upgrade_patches(self, stack, root, config):
        stack.enter_context(patch.object(install, 'ROOT', root))
        stack.enter_context(patch.object(install.tg_install, 'PRIVATE_CONFIG', config))
        stack.enter_context(patch.object(install.tg_install, 'policy_service', return_value=install.UNIT.name))
        def command(args, **kwargs):
            version = 'old' if 'release-old' in args[0] else 'new'
            return subprocess.CompletedProcess(args, 0, 'agent-hook-cli ' + version)
        stack.enter_context(patch.object(install.subprocess, 'run', side_effect=command))
        service = stack.enter_context(patch.object(install, 'service'))
        stack.enter_context(patch.object(install, 'wait_bridge'))
        return service

    def test_upgrade_switches_only_release_and_preserves_private_configuration(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root, previous, source, config = self.upgrade_fixture(directory)
            before = config.read_bytes()
            service = self.upgrade_patches(stack, root, config)
            health = stack.enter_context(patch.object(install, 'wait_health'))
            stack.enter_context(patch('sys.stdout', new_callable=io.StringIO))
            install.upgrade(source)
            self.assertNotEqual((root / 'current').resolve(), previous)
            self.assertEqual((root / 'current/agent-hook-cli').read_text(), 'new-agent-hook-cli')
            self.assertEqual(config.read_bytes(), before)
            health.assert_any_call('http://127.0.0.1:37242/healthz', 'agent-hookd-policy', 'new')
            self.assertNotIn(('daemon-reload',), [c.args for c in service.call_args_list])
            snapshot = next((root / 'snapshots').iterdir())
            install.rollback_upgrade(snapshot)
            self.assertEqual((root / 'current').resolve(), previous)

    def test_upgrade_failed_health_restores_previous_release(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root, previous, source, config = self.upgrade_fixture(directory)
            self.upgrade_patches(stack, root, config)
            stack.enter_context(patch.object(install, 'wait_health', side_effect=[None, RuntimeError('unready'), None]))
            with self.assertRaisesRegex(RuntimeError, 'previous release restored'):
                install.upgrade(source)
            self.assertEqual((root / 'current').resolve(), previous)
            self.assertTrue((root / 'snapshots').is_dir())

    def test_upgrade_refuses_old_backend_before_changing_release(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root, previous, source, config = self.upgrade_fixture(directory)
            self.upgrade_patches(stack, root, config)
            stack.enter_context(patch.object(install.tg_install, 'policy_service', return_value='hermes-guard.service'))
            with self.assertRaisesRegex(RuntimeError, 'already unified'):
                install.upgrade(source)
            self.assertEqual((root / 'current').resolve(), previous)
            self.assertFalse((root / 'snapshots').exists())

    def test_health_requires_matching_deployed_build(self):
        replies = [io.BytesIO(b'{"service":"agent-hookd-policy","buildId":"old"}'),
                   io.BytesIO(b'{"service":"agent-hookd-policy","buildId":"new"}')]
        with patch.object(install.urllib.request, 'urlopen', side_effect=replies), \
             patch.object(install.time, 'sleep') as sleep:
            install.wait_health('http://localhost/healthz', 'agent-hookd-policy', 'new')
            sleep.assert_called_once()

    def test_bridge_startup_retries_connection_failure_and_waits_for_polling(self):
        replies = [ConnectionRefusedError(), io.BytesIO(b'{"telegram_polling": false}'),
                   io.BytesIO(b'{"telegram_polling": true}')]
        with patch.object(install.urllib.request, 'urlopen', side_effect=replies) as request, \
             patch.object(install.time, 'sleep') as sleep:
            install.wait_bridge()
        self.assertEqual(request.call_count, 3)
        self.assertEqual(sleep.call_count, 2)

    def test_bridge_unready_fails_cutover(self):
        with patch.object(install.urllib.request, 'urlopen', side_effect=ConnectionRefusedError()), \
             patch.object(install.time, 'sleep'):
            with self.assertRaisesRegex(RuntimeError, 'TG polling'):
                install.wait_bridge()

    def test_failed_cutover_restores_when_new_unit_not_installed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            snapshot = root / 'snapshot'
            snapshot.mkdir()
            skills = root / 'skills'
            skills.mkdir(mode=0o750)
            (snapshot / 'unified.json').write_text(json.dumps({
                'old_current': None, 'directory_modes': [{'path': str(skills), 'mode': 0o700}]}))
            (root / 'current').symlink_to('/missing/release')
            with patch.object(install, 'ROOT', root), patch.object(install, 'service'), \
                 patch.object(install.subprocess, 'run') as stop, \
                 patch.object(install.tg_install, 'restore') as restore:
                stop.return_value.returncode = 5
                install._restore_failed_cutover(snapshot)
                self.assertFalse(stop.call_args.kwargs['check'])
                restore.assert_called_once_with(snapshot)
            self.assertEqual(skills.stat().st_mode & 0o777, 0o700)
            self.assertFalse((root / 'current').is_symlink())


if __name__ == '__main__':
    unittest.main()

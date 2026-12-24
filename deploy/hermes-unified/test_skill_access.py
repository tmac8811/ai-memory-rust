import importlib.util
import os
import pathlib
import stat
import tempfile
import types
import unittest
import unittest.mock


SPEC = importlib.util.spec_from_file_location(
    "skill_access", pathlib.Path(__file__).with_name("skill_access.py")
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


SOURCE = '''\
def _chown_to_hermes_uid(path):
    pass

def is_managed():
    return False

def _secure_dir(path):
    """Ensure private directories."""
    if is_managed():
        return
    try:
        mode_str = os.environ.get("HERMES_HOME_MODE", "").strip()
        mode = int(mode_str, 8) if mode_str else 0o700
    except ValueError:
        mode = 0o700
    try:
        os.chmod(path, mode)
    except (OSError, NotImplementedError):
        pass
    _chown_to_hermes_uid(path)

def _secure_file(path):
    os.chmod(path, 0o600)
'''


CONSTANTS_SOURCE = '''\
from pathlib import Path
import os

def secure_parent_dir(path: Path) -> None:
    """Restrict permissions on a sensitive file's parent directory."""
    parent = path.parent.resolve()
    # Refuse root and its direct children (/usr, /home, /var, /tmp, ...).
    if parent == Path("/") or len(parent.parts) < 3:
        return
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
'''


class FakePath:
    def __init__(self, text):
        self.text = text

    def __str__(self):
        return self.text


class SkillAccessTests(unittest.TestCase):
    def test_only_exact_directories_get_traverse_bits(self):
        patched = MODULE.patch_source(SOURCE)
        compile(patched, "config.py", "exec")
        calls = []
        fake_os = types.SimpleNamespace(
            environ={}, chmod=lambda path, mode: calls.append((str(path), mode))
        )
        namespace = {"os": fake_os}
        exec(patched, namespace)
        for path in [
            "/home/hermes/.hermes",
            "/home/hermes/.hermes/skills",
            "/home/hermes/.hermes/skills/other",
            "/home/hermes/.hermes-other",
            "/tmp/elsewhere",
        ]:
            namespace["_secure_dir"](FakePath(path))
        namespace["_secure_file"](FakePath("/home/hermes/.hermes/skills/file"))
        self.assertEqual(calls, [
            ("/home/hermes/.hermes", 0o710),
            ("/home/hermes/.hermes/skills", 0o750),
            ("/home/hermes/.hermes/skills/other", 0o700),
            ("/home/hermes/.hermes-other", 0o700),
            ("/tmp/elsewhere", 0o700),
            ("/home/hermes/.hermes/skills/file", 0o600),
        ])

    def test_idempotent_and_marker_tamper_fails_closed(self):
        patched = MODULE.patch_source(SOURCE)
        self.assertEqual(MODULE.patch_source(patched), patched)
        self.assertEqual(patched.count(MODULE.START_MARKER), 1)
        self.assertEqual(patched.count(MODULE.END_MARKER), 1)
        with self.assertRaises(ValueError):
            MODULE.patch_source(patched.replace("0o050", "0o777"))
        with self.assertRaises(ValueError):
            MODULE.patch_source(patched.replace(MODULE.END_MARKER, ""))

    def test_changed_source_structure_fails_closed(self):
        variants = [
            SOURCE.replace("os.chmod(path, mode)", "os.chmod(path, 0o700)"),
            SOURCE.replace("_chown_to_hermes_uid(path)", "other_chown(path)"),
            SOURCE.replace("except (OSError, NotImplementedError):", "except OSError:"),
            SOURCE.replace("    try:\n        os.chmod(path, mode)", "        os.chmod(path, mode)"),
            SOURCE.replace("def _secure_dir(path):", "def _secure_dir(path, other):"),
            SOURCE.replace("    _chown_to_hermes_uid(path)", "    os.chmod(path, mode)\n    _chown_to_hermes_uid(path)"),
        ]
        for source in variants:
            with self.subTest(source=source[-100:]), self.assertRaises((ValueError, SyntaxError)):
                MODULE.patch_source(source)

    def test_fixed_path_apply_is_atomic_and_preserves_metadata(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.cwd()) as root:
            path = pathlib.Path(root) / "config.py"
            path.write_text(SOURCE, encoding="utf-8")
            path.chmod(0o640)
            before = path.stat()
            original_target = MODULE.TARGET
            MODULE.TARGET = path
            try:
                self.assertTrue(MODULE.apply())
                after = path.stat()
                self.assertNotEqual(before.st_ino, after.st_ino)
                self.assertEqual((after.st_uid, after.st_gid), (before.st_uid, before.st_gid))
                self.assertEqual(stat.S_IMODE(after.st_mode), 0o640)
                self.assertEqual(path.read_text(), MODULE.patch_source(SOURCE))
                self.assertFalse(MODULE.apply())
            finally:
                MODULE.TARGET = original_target

    def test_rejects_symlink_target_and_parent(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.cwd()) as root:
            root = pathlib.Path(root)
            real_dir = root / "real"
            real_dir.mkdir()
            real_file = real_dir / "config.py"
            real_file.write_text(SOURCE, encoding="utf-8")
            symlink_file = root / "config.py"
            symlink_file.symlink_to(real_file)
            original_target = MODULE.TARGET
            try:
                MODULE.TARGET = symlink_file
                with self.assertRaises(ValueError):
                    MODULE.apply()
                linked_dir = root / "linked"
                linked_dir.symlink_to(real_dir, target_is_directory=True)
                MODULE.TARGET = linked_dir / "config.py"
                with self.assertRaises(ValueError):
                    MODULE.apply()
            finally:
                MODULE.TARGET = original_target
            self.assertEqual(real_file.read_text(), SOURCE)

    def test_constants_only_exact_directories_get_traverse_bits(self):
        patched = MODULE.patch_constants_source(CONSTANTS_SOURCE)
        compile(patched, "hermes_constants.py", "exec")
        calls = []

        class FakeResolvedPath:
            def __init__(self, text):
                self.text = text
                self.parts = pathlib.PurePosixPath(text).parts

            def resolve(self):
                return self

            @property
            def parent(self):
                return FakeResolvedPath(str(pathlib.PurePosixPath(self.text).parent))

            def __eq__(self, other):
                if isinstance(other, pathlib.PurePosixPath):
                    return self.text == str(other)
                return isinstance(other, FakeResolvedPath) and self.text == other.text

            def __str__(self):
                return self.text

        namespace = {"Path": FakeResolvedPath}
        exec(patched, namespace)
        with unittest.mock.patch("os.chmod", side_effect=lambda path, mode: calls.append((str(path), mode))):
            for path in [
                "/home/hermes/.hermes/auth.json",
                "/home/hermes/.hermes/skills/skill.md",
                "/home/hermes/.hermes/skills/sub/skill.md",
                "/home/hermes/.hermes-other/file",
                "/tmp/elsewhere/file",
            ]:
                namespace["secure_parent_dir"](FakeResolvedPath(path))
        self.assertEqual(calls, [
            ("/home/hermes/.hermes", 0o710),
            ("/home/hermes/.hermes/skills", 0o750),
            ("/home/hermes/.hermes/skills/sub", 0o700),
            ("/home/hermes/.hermes-other", 0o700),
            ("/tmp/elsewhere", 0o700),
        ])

    def test_constants_idempotent_and_marker_tamper_fails_closed(self):
        patched = MODULE.patch_constants_source(CONSTANTS_SOURCE)
        self.assertEqual(MODULE.patch_constants_source(patched), patched)
        self.assertEqual(patched.count(MODULE.START_MARKER), 1)
        self.assertEqual(patched.count(MODULE.END_MARKER), 1)
        with self.assertRaises(ValueError):
            MODULE.patch_constants_source(patched.replace("0o050", "0o777"))
        with self.assertRaises(ValueError):
            MODULE.patch_constants_source(patched.replace(MODULE.END_MARKER, ""))
        with self.assertRaises(ValueError):
            MODULE.patch_constants_source(patched.replace("os.chmod(parent, mode)", "os.chmod(parent, 0o777)"))

    def test_constants_changed_source_structure_fails_closed(self):
        variants = [
            CONSTANTS_SOURCE.replace("os.chmod(parent, 0o700)", "os.chmod(parent, 0o750)"),
            CONSTANTS_SOURCE.replace("except OSError:", "except (OSError, NotImplementedError):"),
            CONSTANTS_SOURCE.replace("    try:\n        os.chmod(parent, 0o700)", "        os.chmod(parent, 0o700)"),
            CONSTANTS_SOURCE.replace("def secure_parent_dir(path: Path) -> None:", "def secure_parent_dir(path: Path, extra=None) -> None:"),
            CONSTANTS_SOURCE.replace("        pass", "        pass\n    os.chmod(parent, 0o700)"),
            CONSTANTS_SOURCE.replace("os.chmod(parent, 0o700)", "os.chmod(path, 0o700)"),
        ]
        for source in variants:
            with self.subTest(source=source[-100:]), self.assertRaises((ValueError, SyntaxError)):
                MODULE.patch_constants_source(source)

    def test_apply_constants_is_atomic_and_rejects_symlinks(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.cwd()) as root:
            root = pathlib.Path(root)
            path = root / "hermes_constants.py"
            path.write_text(CONSTANTS_SOURCE, encoding="utf-8")
            path.chmod(0o644)
            before = path.stat()
            symlink_file = root / "link.py"
            symlink_file.symlink_to(path)
            original_target = MODULE.CONSTANTS_TARGET
            try:
                MODULE.CONSTANTS_TARGET = path
                self.assertTrue(MODULE.apply_constants())
                after = path.stat()
                self.assertNotEqual(before.st_ino, after.st_ino)
                self.assertEqual(stat.S_IMODE(after.st_mode), 0o644)
                self.assertEqual(path.read_text(), MODULE.patch_constants_source(CONSTANTS_SOURCE))
                self.assertFalse(MODULE.apply_constants())
                MODULE.CONSTANTS_TARGET = symlink_file
                with self.assertRaises(ValueError):
                    MODULE.apply_constants()
            finally:
                MODULE.CONSTANTS_TARGET = original_target

    def test_ensure_directory_modes_preserves_existing_bits_and_skips_symlinks_and_files(self):
        with tempfile.TemporaryDirectory(dir=pathlib.Path.cwd()) as root:
            root = pathlib.Path(root)
            hermes_home = root / ".hermes"
            skills_dir = hermes_home / "skills"
            other_dir = hermes_home / "other"
            hermes_home.mkdir(mode=0o700)
            skills_dir.mkdir(mode=0o700)
            other_dir.mkdir(mode=0o700)
            a_file = root / "regular_file"
            a_file.write_text("hi", encoding="utf-8")
            a_file.chmod(0o600)
            target_dir = root / "real_target"
            target_dir.mkdir(mode=0o700)
            symlink_dir = root / "symlink_dir"
            symlink_dir.symlink_to(target_dir, target_is_directory=True)

            MODULE.ensure_directory_modes(hermes_home=hermes_home, skills_dir=skills_dir)
            self.assertEqual(stat.S_IMODE(hermes_home.stat().st_mode), 0o710)
            self.assertEqual(stat.S_IMODE(skills_dir.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(other_dir.stat().st_mode), 0o700)

            # Should not strip existing bits or fail on missing paths
            hermes_home.chmod(0o750)
            MODULE.ensure_directory_modes(hermes_home=hermes_home, skills_dir=root / "missing")
            self.assertEqual(stat.S_IMODE(hermes_home.stat().st_mode), 0o750)

            # Should never touch files, symlinks, or symlink-parented paths
            MODULE.ensure_directory_modes(hermes_home=a_file, skills_dir=symlink_dir)
            self.assertEqual(stat.S_IMODE(a_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(target_dir.stat().st_mode), 0o700)
            MODULE.ensure_directory_modes(hermes_home=symlink_dir / "nested", skills_dir=symlink_dir)
            self.assertEqual(stat.S_IMODE(target_dir.stat().st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()

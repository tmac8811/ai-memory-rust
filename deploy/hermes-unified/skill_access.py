"""Apply the narrowly scoped Hermes skill-directory traversal fix.

Run as root on the Hermes host. The target is intentionally fixed; this script
does not accept a caller-supplied source path.
"""

from __future__ import annotations

import argparse
import ast
import os
import stat
import tempfile
from pathlib import Path


TARGET = Path("/opt/hermes-gateway/venv/lib/python3.11/site-packages/hermes_cli/config.py")
CONSTANTS_TARGET = Path("/opt/hermes-gateway/venv/lib/python3.11/site-packages/hermes_constants.py")
START_MARKER = "# hermes-unified skill access patch v1"
END_MARKER = "# end hermes-unified skill access patch v1"
HERMES_HOME = Path("/home/hermes/.hermes")
HERMES_SKILLS_DIR = Path("/home/hermes/.hermes/skills")


def _is_call(statement: ast.stmt, owner: str, method: str, args: tuple[str, ...]) -> bool:
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return False
    call = statement.value
    function = call.func
    return (
        isinstance(function, ast.Attribute)
        and isinstance(function.value, ast.Name)
        and function.value.id == owner
        and function.attr == method
        and not call.keywords
        and len(call.args) == len(args)
        and all(isinstance(arg, ast.Name) and arg.id == name for arg, name in zip(call.args, args))
    )


def _is_expected_except(handler: ast.ExceptHandler) -> bool:
    names = handler.type
    return (
        isinstance(names, ast.Tuple)
        and len(names.elts) == 2
        and all(isinstance(item, ast.Name) for item in names.elts)
        and [item.id for item in names.elts] == ["OSError", "NotImplementedError"]
        and len(handler.body) == 1
        and isinstance(handler.body[0], ast.Pass)
    )


def _is_chown(statement: ast.stmt) -> bool:
    return (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Call)
        and isinstance(statement.value.func, ast.Name)
        and statement.value.func.id == "_chown_to_hermes_uid"
        and not statement.value.keywords
        and len(statement.value.args) == 1
        and isinstance(statement.value.args[0], ast.Name)
        and statement.value.args[0].id == "path"
    )


def _seam(source: str) -> tuple[int, str]:
    if "\r" in source:
        raise ValueError("unsupported config.py line endings")
    tree = ast.parse(source, filename=str(TARGET))
    functions = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "_secure_dir"
    ]
    if len(functions) != 1 or not isinstance(functions[0], ast.FunctionDef):
        raise ValueError("expected exactly one top-level _secure_dir function")
    function = functions[0]
    if len(function.args.args) != 1 or function.args.args[0].arg != "path":
        raise ValueError("_secure_dir signature changed")
    if sum(
        _is_call(node, "os", "chmod", ("path", "mode"))
        for node in ast.walk(function)
    ) != 1:
        raise ValueError("_secure_dir chmod call is not unique")
    candidates = []
    for index, statement in enumerate(function.body[:-1]):
        if not isinstance(statement, ast.Try):
            continue
        if (
            len(statement.body) == 1
            and _is_call(statement.body[0], "os", "chmod", ("path", "mode"))
            and len(statement.handlers) == 1
            and _is_expected_except(statement.handlers[0])
            and not statement.orelse
            and not statement.finalbody
            and _is_chown(function.body[index + 1])
        ):
            candidates.append(statement)
    if len(candidates) != 1:
        raise ValueError("_secure_dir chmod/chown structure changed")
    lines = source.splitlines(keepends=True)
    line_number = candidates[0].lineno
    line = lines[line_number - 1]
    indent = line[: len(line) - len(line.lstrip(" \t"))]
    if indent != "    " or line.strip() != "try:":
        raise ValueError("_secure_dir chmod indentation changed")
    if lines[candidates[0].body[0].lineno - 1] != "        os.chmod(path, mode)\n":
        raise ValueError("_secure_dir chmod source changed")
    return line_number - 1, indent


def _patch_block(indent: str) -> str:
    return (
        f"{indent}{START_MARKER}\n"
        f'{indent}if str(path) == "/home/hermes/.hermes":\n'
        f"{indent}    mode |= 0o010\n"
        f'{indent}elif str(path) == "/home/hermes/.hermes/skills":\n'
        f"{indent}    mode |= 0o050\n"
        f"{indent}{END_MARKER}\n"
    )


def patch_source(source: str) -> str:
    """Return patched config.py source, or raise on an unfamiliar layout."""
    marker_present = START_MARKER in source or END_MARKER in source
    if marker_present:
        if source.count(START_MARKER) != 1 or source.count(END_MARKER) != 1:
            raise ValueError("partial or duplicate skill access patch")
        line_index, indent = _seam(source)
        block = _patch_block(indent)
        lines = source.splitlines(keepends=True)
        prefix = "".join(lines[:line_index])
        if not prefix.endswith(block):
            raise ValueError("skill access patch differs from the approved block")
        original = source.replace(block, "", 1)
        original_index, original_indent = _seam(original)
        original_lines = original.splitlines(keepends=True)
        if "".join(original_lines[:original_index]) + block + "".join(original_lines[original_index:]) != source:
            raise ValueError("skill access patch is misplaced")
        if original_indent != indent:
            raise ValueError("skill access patch indentation changed")
        return source
    line_index, indent = _seam(source)
    lines = source.splitlines(keepends=True)
    return "".join(lines[:line_index]) + _patch_block(indent) + "".join(lines[line_index:])


def _is_os_chmod_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "os"
        and node.func.attr == "chmod"
    )


def _is_constants_except(handler: ast.ExceptHandler) -> bool:
    return (
        isinstance(handler.type, ast.Name)
        and handler.type.id == "OSError"
        and handler.name is None
        and len(handler.body) == 1
        and isinstance(handler.body[0], ast.Pass)
    )


def _is_chmod_parent(statement: ast.stmt, *, patched: bool) -> bool:
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return False
    call = statement.value
    function = call.func
    if not (
        isinstance(function, ast.Attribute)
        and isinstance(function.value, ast.Name)
        and function.value.id == "os"
        and function.attr == "chmod"
        and not call.keywords
        and len(call.args) == 2
        and isinstance(call.args[0], ast.Name)
        and call.args[0].id == "parent"
    ):
        return False
    second = call.args[1]
    if patched:
        return isinstance(second, ast.Name) and second.id == "mode"
    return isinstance(second, ast.Constant) and type(second.value) is int and second.value == 0o700


def _constants_seam(source: str, *, patched: bool = False) -> tuple[int, int, str]:
    if "\r" in source:
        raise ValueError("unsupported hermes_constants.py line endings")
    tree = ast.parse(source, filename=str(CONSTANTS_TARGET))
    functions = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "secure_parent_dir"
    ]
    if len(functions) != 1 or not isinstance(functions[0], ast.FunctionDef):
        raise ValueError("expected exactly one top-level secure_parent_dir function")
    function = functions[0]
    if (
        len(function.args.args) != 1
        or function.args.args[0].arg != "path"
        or function.args.posonlyargs
        or function.args.kwonlyargs
        or function.args.vararg
        or function.args.kwarg
        or function.args.defaults
    ):
        raise ValueError("secure_parent_dir signature changed")
    if sum(_is_os_chmod_call(node) for node in ast.walk(function)) != 1:
        raise ValueError("secure_parent_dir chmod call is not unique")
    candidates = [
        statement for statement in function.body
        if isinstance(statement, ast.Try)
        and len(statement.body) == 1
        and _is_chmod_parent(statement.body[0], patched=patched)
        and len(statement.handlers) == 1
        and _is_constants_except(statement.handlers[0])
        and not statement.orelse
        and not statement.finalbody
    ]
    if len(candidates) != 1:
        raise ValueError("secure_parent_dir chmod structure changed")
    lines = source.splitlines(keepends=True)
    try_line_index = candidates[0].lineno - 1
    chmod_line_index = candidates[0].body[0].lineno - 1
    line = lines[try_line_index]
    indent = line[: len(line) - len(line.lstrip(" \t"))]
    if indent != "    " or line != "    try:\n":
        raise ValueError("secure_parent_dir chmod indentation changed")
    expected_chmod = "        os.chmod(parent, mode)\n" if patched else "        os.chmod(parent, 0o700)\n"
    if lines[chmod_line_index] != expected_chmod:
        raise ValueError("secure_parent_dir chmod source changed")
    return try_line_index, chmod_line_index, indent


def _constants_patch_block(indent: str) -> str:
    return (
        f"{indent}{START_MARKER}\n"
        f"{indent}mode = 0o700\n"
        f'{indent}if str(parent) == "/home/hermes/.hermes":\n'
        f"{indent}    mode |= 0o010\n"
        f'{indent}elif str(parent) == "/home/hermes/.hermes/skills":\n'
        f"{indent}    mode |= 0o050\n"
        f"{indent}{END_MARKER}\n"
    )


def patch_constants_source(source: str) -> str:
    """Return patched hermes_constants.py source, or raise on an unfamiliar layout."""
    marker_present = START_MARKER in source or END_MARKER in source
    if marker_present:
        if source.count(START_MARKER) != 1 or source.count(END_MARKER) != 1:
            raise ValueError("partial or duplicate skill access patch")
        try_line_index, chmod_line_index, indent = _constants_seam(source, patched=True)
        block = _constants_patch_block(indent)
        lines = source.splitlines(keepends=True)
        prefix = "".join(lines[:try_line_index])
        if not prefix.endswith(block):
            raise ValueError("skill access patch differs from the approved block")
        block_lines = block.splitlines(keepends=True)
        unpatched_lines = list(lines)
        unpatched_lines[chmod_line_index] = "        os.chmod(parent, 0o700)\n"
        del unpatched_lines[try_line_index - len(block_lines) : try_line_index]
        unpatched = "".join(unpatched_lines)
        _constants_seam(unpatched, patched=False)
        if patch_constants_source(unpatched) != source:
            raise ValueError("skill access patch is misplaced")
        return source
    try_line_index, chmod_line_index, indent = _constants_seam(source, patched=False)
    lines = source.splitlines(keepends=True)
    lines[chmod_line_index] = "        os.chmod(parent, mode)\n"
    return "".join(lines[:try_line_index]) + _constants_patch_block(indent) + "".join(lines[try_line_index:])


def _apply_file(target: Path, patch_fn) -> bool:
    """Symlink-safe atomic patch helper for an installed Python file."""
    if target.parent.resolve(strict=True) != target.parent:
        raise ValueError(f"{target.name} parent path contains a symlink")
    metadata = target.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError(f"{target.name} target is not a regular file")
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise ValueError(f"{target.name} changed while opening")
        with os.fdopen(fd, "r", encoding="utf-8", newline="") as stream:
            fd = -1
            original = stream.read()
    finally:
        if fd >= 0:
            os.close(fd)
    patched = patch_fn(original)
    if patched == original:
        return False
    compile(patched, str(target), "exec")
    temp_fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.skill-access-", dir=target.parent)
    try:
        os.fchmod(temp_fd, stat.S_IMODE(metadata.st_mode))
        temp_metadata = os.fstat(temp_fd)
        if (temp_metadata.st_uid, temp_metadata.st_gid) != (metadata.st_uid, metadata.st_gid):
            os.fchown(temp_fd, metadata.st_uid, metadata.st_gid)
        with os.fdopen(temp_fd, "w", encoding="utf-8", newline="") as stream:
            temp_fd = -1
            stream.write(patched)
            stream.flush()
            os.fsync(stream.fileno())
        current = target.lstat()
        if (current.st_dev, current.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise ValueError(f"{target.name} changed before replacement")
        os.replace(temp_name, target)
        directory_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temp_fd >= 0:
            os.close(temp_fd)
        if os.path.exists(temp_name):
            os.unlink(temp_name)
    return True


def apply() -> bool:
    """Atomically patch the fixed installed config.py; return whether it changed."""
    return _apply_file(TARGET, patch_source)


def apply_constants() -> bool:
    """Atomically patch the fixed installed hermes_constants.py; return whether it changed."""
    return _apply_file(CONSTANTS_TARGET, patch_constants_source)


def ensure_directory_modes(
    hermes_home: Path = HERMES_HOME,
    skills_dir: Path = HERMES_SKILLS_DIR,
) -> None:
    """Ensure traverse/read group bits on Hermes directories without following symlinks."""
    for path, bit in ((hermes_home, 0o010), (skills_dir, 0o050)):
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(metadata.st_mode):
            continue
        if path.parent.resolve(strict=True) != path.parent:
            continue
        mode = stat.S_IMODE(metadata.st_mode)
        if (mode & bit) != bit:
            os.chmod(path, mode | bit)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="apply the fixed-path patch (default)")
    parser.parse_args()
    config_changed = apply()
    constants_changed = apply_constants()
    ensure_directory_modes()
    print(
        "Hermes skill access: "
        f"config.py={'applied' if config_changed else 'already present'}, "
        f"hermes_constants.py={'applied' if constants_changed else 'already present'}, "
        "directory modes verified"
    )


if __name__ == "__main__":
    main()

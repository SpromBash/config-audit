"""Proof that the local audit is read-only, and RealFS behaviour.

Three independent checks:

1. static: the source of config_audit/local/ contains no call that writes,
   deletes, changes permissions or starts processes, and every os.open uses
   read-only flags;
2. dynamic: a full audit through RealFS over a real directory tree, with every
   writing function of os/shutil replaced by a trap, leaves the tree identical
   (content, mode and mtime of every entry);
3. symbolic links are never followed.
"""

from __future__ import annotations

import ast
import hashlib
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

from config_audit.config import load_config
from config_audit.errors import CheckError, ConfigError
from config_audit.local import fs as local_fs
from config_audit.local.audit import audit_local
from config_audit.local.fs import RealFS, load_owners, passwd_entries
from tests.fakefs import PASSWD, SSHD, standard_system

LOCAL_SRC = Path(__file__).parent.parent / "src" / "config_audit" / "local"
FORBIDDEN = {
    # changing files, permissions, owners or times
    "chmod", "lchmod", "fchmod", "chown", "lchown", "fchown", "utime", "touch", "truncate",
    "ftruncate", "chflags",
    # creating, deleting, moving
    "unlink", "remove", "removedirs", "rmdir", "rmtree", "rename", "renames", "replace",
    "mkdir", "makedirs", "mkfifo", "mknod", "symlink", "link", "move", "copy", "copy2",
    "copyfile", "copytree",
    # writing content
    "write", "writelines", "write_text", "write_bytes", "dump", "safe_dump",
    # running things
    "system", "popen", "Popen", "run", "call", "check_call", "check_output", "spawnv",
    "execv", "execve", "execvp", "startfile", "kill",
}
AMBIGUOUS = {"replace", "remove", "copy", "move", "link", "run", "call", "kill", "dump",
             "write", "writelines"}
RISKY = {"os", "shutil", "subprocess", "Path", "pathlib", "sys"}
READ_ONLY_FLAGS = {"O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"}


def sources() -> list[tuple[Path, ast.AST]]:
    return [(p, ast.parse(p.read_text(encoding="utf-8"))) for p in sorted(LOCAL_SRC.glob("*.py"))]


def test_static_no_writing_calls() -> None:
    offenders = []
    for path, tree in sources():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else \
                    func.id if isinstance(func, ast.Name) else ""
                receiver = func.value.id if isinstance(func, ast.Attribute) and \
                    isinstance(func.value, ast.Name) else ""
                # "replace", "copy", "run"... are also str/dict/list methods: they only
                # count when called on os, shutil, subprocess or a Path.
                if name in FORBIDDEN and (name not in AMBIGUOUS or receiver in RISKY):
                    offenders.append(f"{path.name}:{node.lineno} {receiver}.{name}()")
                if name == "open" and isinstance(func, ast.Name):  # builtin open()
                    offenders.append(f"{path.name}:{node.lineno} open() (use LocalFS)")
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module or ""]
                if any(m.split(".")[0] in ("subprocess", "shutil", "tempfile") for m in modules):
                    offenders.append(f"{path.name}:{node.lineno} imports {modules}")
    assert offenders == []


def test_static_os_open_flags_are_read_only() -> None:
    found_open = False
    for path, tree in sources():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    node.func.attr == "open":
                found_open = True
                flags = {n.attr for n in ast.walk(node.args[1]) if isinstance(n, ast.Attribute)}
                flags |= {n.value for n in ast.walk(node.args[1])  # getattr(os, "O_NOFOLLOW")
                          if isinstance(n, ast.Constant) and isinstance(n.value, str)}
                assert flags <= READ_ONLY_FLAGS, f"{path.name}:{node.lineno} opens with {flags}"
    assert found_open  # the check above really inspected something


def test_the_static_check_would_catch_a_write(tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """The scanner itself works: planted writes are reported, str.replace is not."""
    planted = tmp_path / "planted.py"
    planted.write_text("import os\nos.chmod('/etc/shadow', 0o777)\nos.replace('a', 'b')\n"
                       "'x'.replace('a', 'b')\n", encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "LOCAL_SRC", tmp_path)
    with pytest.raises(AssertionError) as info:
        test_static_no_writing_calls()
    assert "os.chmod()" in str(info.value) and "os.replace()" in str(info.value)
    assert ".replace()" not in str(info.value).replace("os.replace()", "")


# --------------------------------------------------------------------------- #
# Dynamic: RealFS over a real tree, with traps on every writing function
# --------------------------------------------------------------------------- #
def build_tree(root: Path) -> None:
    for d in ("etc/ssh/sshd_config.d", "etc/sudoers.d", "etc/cron.d", "usr/bin", "tmp",
              "home/kali/.ssh", "root"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "etc/passwd").write_text(PASSWD, encoding="utf-8")
    (root / "etc/group").write_text("root:x:0:\n", encoding="utf-8")
    (root / "etc/shadow").write_text("root:*:19000:0:99999:7:::\n", encoding="utf-8")
    (root / "etc/ssh/sshd_config").write_text(SSHD, encoding="utf-8")
    (root / "etc/sudoers").write_text("root ALL=(ALL) ALL\n", encoding="utf-8")
    (root / "usr/bin/tool").write_bytes(b"\x7fELF fake")
    (root / "home/kali/.ssh/id_ed25519").write_text("not a real key", encoding="utf-8")


def snapshot(root: Path) -> dict[str, tuple[int, int, str]]:
    state = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in [*dirnames, *filenames]:
            p = Path(dirpath, name)
            st = os.lstat(p)
            digest = hashlib.sha256(p.read_bytes()).hexdigest() if stat.S_ISREG(st.st_mode) \
                else ""
            state[str(p.relative_to(root))] = (st.st_mode, st.st_mtime_ns, digest)
    return state


@pytest.fixture()
def posix_fs(monkeypatch: pytest.MonkeyPatch) -> None:
    """On Windows, let RealFS run (modes are meaningless there, reads are not).
    Patches RealFS's own check, not os.name (that would break pathlib)."""
    monkeypatch.setattr(local_fs, "_is_posix", lambda: True)


def test_full_audit_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                    posix_fs: None) -> None:
    root = tmp_path / "system"
    build_tree(root)
    before = snapshot(root)
    calls: list[str] = []

    def trap(name: str) -> object:
        def fail(*args: object, **kwargs: object) -> None:
            calls.append(name)
            raise AssertionError(f"the local audit called {name}")
        return fail

    for name in ("chmod", "chown", "lchown", "unlink", "remove", "rename", "replace", "mkdir",
                 "makedirs", "rmdir", "symlink", "link", "utime", "truncate", "write", "system"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, trap(f"os.{name}"))
    for name in ("rmtree", "move", "copy", "copy2", "copyfile", "chown"):
        monkeypatch.setattr(shutil, name, trap(f"shutil.{name}"))

    settings = load_config(search_user_config=False).local
    result = audit_local(RealFS(root), settings)
    monkeypatch.undo()  # restore os before inspecting the tree

    assert calls == []
    assert snapshot(root) == before
    assert isinstance(result.findings, list)  # it really ran


# --------------------------------------------------------------------------- #
# RealFS behaviour
# --------------------------------------------------------------------------- #
def test_realfs_refuses_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(local_fs, "_is_posix", lambda: False)
    with pytest.raises(ConfigError, match="needs a Linux/Unix system"):
        RealFS(Path("/"))


def test_realfs_reads_under_root(tmp_path: Path, posix_fs: None) -> None:
    build_tree(tmp_path)
    fs = RealFS(tmp_path)
    assert fs.label == str(tmp_path)
    info = fs.lstat("/etc/passwd")
    assert info is not None and info.is_file and info.path == "/etc/passwd"
    assert fs.lstat("/etc/missing") is None
    assert fs.lstat("/etc/passwd/child") is None  # a file is not a directory
    assert fs.read_text("/etc/passwd") == PASSWD
    assert fs.read_text("/etc/missing") is None
    with pytest.raises(CheckError, match="not a regular file|cannot read"):
        fs.read_text("/etc")
    assert fs.listdir("/etc/ssh") == ["sshd_config", "sshd_config.d"]
    assert fs.listdir("/etc/passwd") == [] and fs.listdir("/nope") == []
    with pytest.raises(ValueError, match="absolute path expected"):
        fs.lstat("etc/passwd")
    walked = [i.path for i in fs.walk("/etc", 1000)]
    assert "/etc/ssh/sshd_config" in walked and "/etc/passwd" in walked
    with pytest.raises(CheckError, match="more than 3 entries"):
        list(fs.walk("/etc", 3))
    assert list(fs.walk("/missing", 10)) == [] and fs.unreadable == ["/missing"]


def test_owners_come_from_the_audited_system() -> None:
    fs = standard_system()
    owners = load_owners(fs)
    assert (owners.user(1000), owners.group(42), owners.user(4242)) == ("kali", "shadow", "4242")
    assert ("kali", 1000, "/home/kali") in passwd_entries(fs)
    fs.denied |= {"/etc/passwd", "/etc/group"}
    assert load_owners(fs).users == {} and passwd_entries(fs) == []


def test_symlinks_are_never_followed(tmp_path: Path, posix_fs: None) -> None:
    secret = tmp_path / "outside" / "secret"
    secret.parent.mkdir()
    secret.write_text("TOP SECRET", encoding="utf-8")
    root = tmp_path / "system"
    (root / "etc").mkdir(parents=True)
    try:
        (root / "etc" / "trap").symlink_to(secret)
        (root / "etc" / "dirtrap").symlink_to(secret.parent, target_is_directory=True)
    except OSError:  # pragma: no cover  # Windows without the symlink privilege
        pytest.skip("cannot create symbolic links here")
    fs = RealFS(root)
    info = fs.lstat("/etc/trap")
    assert info is not None and info.is_symlink  # the link itself, not the target
    if hasattr(os, "O_NOFOLLOW"):  # POSIX: open() refuses the link
        with pytest.raises(CheckError):
            fs.read_text("/etc/trap")
    walked = [i.path for i in fs.walk("/etc", 100)]
    assert "/etc/dirtrap/secret" not in walked  # never descends into a linked directory

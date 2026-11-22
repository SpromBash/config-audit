"""Read-only access to the audited filesystem.

Checks never touch ``os`` directly: they ask a :class:`LocalFS` for metadata
and text. That keeps the audit read-only by construction (this module offers
no way to write) and lets tests use an in-memory filesystem with any owners
and modes, so Linux permission logic is tested on any OS.

:class:`RealFS` rules:

* ``lstat`` everywhere; symbolic links are reported as links and never
  followed (no ``stat``, no descending into linked directories), and files are
  opened with ``O_NOFOLLOW``: a planted ``/etc/x -> /root/secret`` link does
  nothing.
* Files are opened ``O_RDONLY`` (plus ``O_NONBLOCK`` so a FIFO cannot block the
  audit) and read up to a size limit.
* ``root`` lets you audit a mounted image (``--root /mnt/disk``): every path
  is resolved under it and owners come from that system's /etc/passwd.
* Pseudo-filesystems (/proc, /sys, /dev, /run) are never walked.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from config_audit.errors import CheckError, ConfigError

MAX_READ = 1024 * 1024  # config files are small; never read more than 1 MiB
PSEUDO_DIRS = ("/proc", "/sys", "/dev", "/run")


@dataclass(frozen=True)
class FileInfo:
    path: str  # absolute path inside the audited system ("/etc/shadow")
    mode: int  # st_mode
    uid: int
    gid: int

    @property
    def is_dir(self) -> bool:
        return stat.S_ISDIR(self.mode)

    @property
    def is_file(self) -> bool:
        return stat.S_ISREG(self.mode)

    @property
    def is_symlink(self) -> bool:
        return stat.S_ISLNK(self.mode)

    @property
    def perms(self) -> int:
        return stat.S_IMODE(self.mode)

    @property
    def octal(self) -> str:
        return f"{self.perms:04o}"

    def ls(self, owners: Owners) -> str:
        """'-rw-r--r-- root:shadow /etc/shadow' (for evidence)."""
        return f"{stat.filemode(self.mode)} {owners.user(self.uid)}:" \
               f"{owners.group(self.gid)} {self.path}"


@dataclass
class Owners:
    """uid/gid -> name, from the audited system's /etc/passwd and /etc/group."""

    users: dict[int, str] = field(default_factory=dict)
    groups: dict[int, str] = field(default_factory=dict)

    def user(self, uid: int) -> str:
        return self.users.get(uid, str(uid))

    def group(self, gid: int) -> str:
        return self.groups.get(gid, str(gid))


class LocalFS(Protocol):
    label: str  # shown in reports: "/" or the --root path
    unreadable: list[str]  # directories walk() could not list

    def lstat(self, path: str) -> FileInfo | None:
        """Metadata of ``path`` itself (never its link target); None if missing."""

    def read_text(self, path: str) -> str | None:
        """Text of a regular file (None if missing); CheckError if not readable."""

    def listdir(self, path: str) -> list[str]:
        """Sorted entry names ([] if missing); CheckError if not readable."""

    def walk(self, top: str, max_entries: int) -> Iterator[FileInfo]:
        """Every entry under ``top`` (not following links, skipping pseudo-fs).
        Raises CheckError when more than ``max_entries`` entries were seen."""


def _is_posix() -> bool:
    return os.name == "posix"


class RealFS:
    def __init__(self, root: Path = Path("/")) -> None:
        if not _is_posix():
            raise ConfigError("The local audit needs a Linux/Unix system (file modes and "
                              "owners do not exist on Windows). Run it on Kali/Parrot.")
        self.root = root
        self.label = str(root)
        self.unreadable: list[str] = []

    def _real(self, path: str) -> str:
        if not path.startswith("/"):
            raise ValueError(f"absolute path expected: {path}")
        return os.path.join(str(self.root), path.lstrip("/"))

    def lstat(self, path: str) -> FileInfo | None:
        try:
            st = os.lstat(self._real(path))
        except FileNotFoundError:
            return None
        except NotADirectoryError:
            return None
        except PermissionError as exc:
            raise CheckError(f"cannot stat {path}: {exc.strerror}") from None
        return FileInfo(path, st.st_mode, st.st_uid, st.st_gid)

    def read_text(self, path: str) -> str | None:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(self._real(path), flags)
        except FileNotFoundError:
            return None
        except OSError as exc:  # PermissionError, ELOOP (it is a symlink)...
            raise CheckError(f"cannot read {path}: {exc.strerror}") from None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise CheckError(f"{path} is not a regular file")
            data = os.read(fd, MAX_READ)
        finally:
            os.close(fd)
        return data.decode("utf-8", errors="replace")

    def listdir(self, path: str) -> list[str]:
        info = self.lstat(path)
        if info is None or not info.is_dir:  # missing, a file, or a link: nothing to list
            return []
        try:
            return sorted(os.listdir(self._real(path)))
        except PermissionError as exc:
            raise CheckError(f"cannot list {path}: {exc.strerror}") from None

    def walk(self, top: str, max_entries: int) -> Iterator[FileInfo]:
        seen = 0
        stack = [top]
        while stack:
            current = stack.pop()
            if current in PSEUDO_DIRS:
                continue
            try:
                with os.scandir(self._real(current)) as entries:
                    children = sorted(entries, key=lambda e: e.name)
            except (PermissionError, NotADirectoryError, FileNotFoundError):
                self.unreadable.append(current)
                continue
            for entry in children:
                seen += 1
                if seen > max_entries:
                    raise CheckError(f"more than {max_entries} entries under {top} "
                                     "(local.max_walk_entries)")
                path = f"{current.rstrip('/')}/{entry.name}"
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                info = FileInfo(path, st.st_mode, st.st_uid, st.st_gid)
                yield info
                if info.is_dir:  # a symlink to a directory is NOT a directory here
                    stack.append(path)


def load_owners(fs: LocalFS) -> Owners:
    """Names from the audited system's own account files (not the auditor's)."""
    owners = Owners()
    for path, table in (("/etc/passwd", owners.users), ("/etc/group", owners.groups)):
        try:
            text = fs.read_text(path) or ""
        except CheckError:
            continue
        for line in text.splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[2].isdigit():
                table.setdefault(int(parts[2]), parts[0])
    return owners


def passwd_entries(fs: LocalFS) -> list[tuple[str, int, str]]:
    """(user, uid, home) from the audited /etc/passwd."""
    try:
        text = fs.read_text("/etc/passwd") or ""
    except CheckError:
        return []
    entries = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[2].isdigit() and parts[5].startswith("/"):
            entries.append((parts[0], int(parts[2]), parts[5]))
    return entries

"""An in-memory LocalFS: Linux owners and modes on any OS, for the local audit tests."""

from __future__ import annotations

import stat
from collections.abc import Iterator
from dataclasses import dataclass

from config_audit.errors import CheckError
from config_audit.local.fs import PSEUDO_DIRS, FileInfo

ROOT, SHADOW, KALI = 0, 42, 1000  # uids/gids used below


@dataclass
class Entry:
    info: FileInfo
    content: str = ""


class FakeFS:
    def __init__(self) -> None:
        self.label = "/"
        self.unreadable: list[str] = []
        self.entries: dict[str, Entry] = {"/": Entry(FileInfo("/", stat.S_IFDIR | 0o755, 0, 0))}
        self.denied: set[str] = set()  # paths whose content/listing raises CheckError
        self.stat_denied: set[str] = set()  # paths whose lstat raises CheckError

    # -- building -------------------------------------------------------------------
    def _add(self, path: str, mode: int, uid: int, gid: int, content: str = "") -> None:
        parent = path.rsplit("/", 1)[0] or "/"
        if parent not in self.entries:
            self.dir(parent)
        self.entries[path] = Entry(FileInfo(path, mode, uid, gid), content)

    def file(self, path: str, perms: int = 0o644, uid: int = ROOT, gid: int = ROOT,
             content: str = "") -> FakeFS:
        self._add(path, stat.S_IFREG | perms, uid, gid, content)
        return self

    def dir(self, path: str, perms: int = 0o755, uid: int = ROOT, gid: int = ROOT) -> FakeFS:
        self._add(path, stat.S_IFDIR | perms, uid, gid)
        return self

    def link(self, path: str) -> FakeFS:
        self._add(path, stat.S_IFLNK | 0o777, ROOT, ROOT)
        return self

    def chmod(self, path: str, perms: int, uid: int | None = None,
              gid: int | None = None) -> FakeFS:
        """Change a test fixture (the audit itself never writes)."""
        old = self.entries[path].info
        self.entries[path].info = FileInfo(path, stat.S_IFMT(old.mode) | perms,
                                           old.uid if uid is None else uid,
                                           old.gid if gid is None else gid)
        return self

    # -- LocalFS protocol -------------------------------------------------------------
    def lstat(self, path: str) -> FileInfo | None:
        if path in self.stat_denied:
            raise CheckError(f"cannot stat {path}: Permission denied")
        entry = self.entries.get(path)
        return entry.info if entry else None

    def read_text(self, path: str) -> str | None:
        if path in self.denied:
            raise CheckError(f"cannot read {path}: Permission denied")
        entry = self.entries.get(path)
        if entry is None:
            return None
        if not entry.info.is_file:  # links are never followed, like O_NOFOLLOW
            raise CheckError(f"cannot read {path}: not a regular file")
        return entry.content

    def listdir(self, path: str) -> list[str]:
        if path in self.denied:
            raise CheckError(f"cannot list {path}: Permission denied")
        entry = self.entries.get(path)
        if entry is None or not entry.info.is_dir:
            return []
        prefix = path.rstrip("/") + "/"
        return sorted(p[len(prefix):] for p in self.entries
                      if p.startswith(prefix) and "/" not in p[len(prefix):])

    def walk(self, top: str, max_entries: int) -> Iterator[FileInfo]:
        seen, stack = 0, [top]
        while stack:
            current = stack.pop()
            if current in PSEUDO_DIRS:
                continue
            if current in self.denied:
                self.unreadable.append(current)
                continue
            for name in self.listdir(current):
                seen += 1
                if seen > max_entries:
                    raise CheckError(f"more than {max_entries} entries under {top} "
                                     "(local.max_walk_entries)")
                info = self.entries[f"{current.rstrip('/')}/{name}"].info
                yield info
                if info.is_dir:
                    stack.append(info.path)


PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
kali:x:1000:1000:Kali,,,:/home/kali:/usr/bin/zsh
"""
GROUP = "root:x:0:\nshadow:x:42:\nsudo:x:27:kali\nkali:x:1000:\nssh_keys:x:996:\n"
SSHD = """# hardened
Include /etc/ssh/sshd_config.d/*.conf
PermitRootLogin no
PasswordAuthentication no
"""
SUDOERS = """Defaults env_reset
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d
"""


def standard_system() -> FakeFS:
    """A hardened Kali/Debian: the local audit must find nothing here."""
    fs = FakeFS()
    fs.dir("/etc").file("/etc/passwd", content=PASSWD).file("/etc/group", content=GROUP)
    fs.file("/etc/shadow", 0o640, ROOT, SHADOW).file("/etc/gshadow", 0o640, ROOT, SHADOW)
    fs.file("/etc/sudoers", 0o440, content=SUDOERS)
    fs.dir("/etc/sudoers.d", 0o750).file("/etc/sudoers.d/README", 0o440, content="# none")
    fs.dir("/etc/ssh").file("/etc/ssh/sshd_config", content=SSHD)
    fs.dir("/etc/ssh/sshd_config.d")
    fs.file("/etc/ssh/ssh_host_ed25519_key", 0o600).file("/etc/ssh/ssh_host_ed25519_key.pub")
    fs.file("/etc/crontab").dir("/etc/cron.d").file("/etc/cron.d/e2scrub_all")
    fs.file("/etc/profile").dir("/etc/profile.d").file("/etc/profile.d/bash_completion.sh")
    fs.dir("/etc/systemd/system").link("/etc/systemd/system/sshd.service")  # a 0777 link
    fs.file("/etc/environment", content='PATH="/usr/local/bin:/usr/bin:/bin"\n')
    fs.dir("/tmp", 0o1777).dir("/var/tmp", 0o1777).dir("/dev/shm", 0o1777)
    fs.dir("/usr/bin").file("/usr/bin/passwd", 0o4755).file("/usr/bin/sudo", 0o4755)
    fs.file("/usr/bin/crontab", 0o2755, gid=105).file("/usr/bin/ls", 0o755)
    fs.file("/usr/bin/bash", 0o755).file("/usr/bin/python3.11", 0o755)
    fs.dir("/usr/local/bin").dir("/usr/local/sbin").dir("/usr/sbin").dir("/var/lib")
    fs.link("/bin").link("/sbin").link("/lib")  # /usr merge: links, never walked
    fs.dir("/root", 0o700).dir("/root/.ssh", 0o700)
    fs.dir("/home").dir("/home/kali", 0o750, KALI, KALI).dir("/home/kali/.ssh", 0o700, KALI,
                                                              KALI)
    fs.file("/home/kali/.ssh/id_ed25519", 0o600, KALI, KALI)
    fs.file("/home/kali/.ssh/id_ed25519.pub", 0o644, KALI, KALI)
    fs.file("/home/kali/.ssh/authorized_keys", 0o600, KALI, KALI)
    return fs

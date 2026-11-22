"""Local Linux checks: each one reads metadata or text through :class:`LocalFS`.

Each check adds findings or "not checked" entries to a :class:`LocalContext`;
none raises past it. Criteria that avoid common false positives:

* /etc/shadow readable by the ``shadow`` group (Debian) or host keys readable
  by ``ssh_keys`` (RHEL) is the distribution default, not a flaw.
* A symbolic link's own mode is always 0777 and meaningless: links are skipped.
* "Writable by non-root" counts the group only when it is not root's group,
  and counts a non-root OWNER even without the write bit (an owner can chmod).
* sshd uses the FIRST value of an option; lines after ``Match`` are not global.
"""

from __future__ import annotations

import re
import stat
from collections.abc import Iterable
from dataclasses import dataclass, field

from config_audit.config import bundled_text, parse_yaml
from config_audit.errors import CheckError
from config_audit.local.fs import FileInfo, LocalFS, Owners, passwd_entries
from config_audit.log import get_logger
from config_audit.models import Area, AuditResult, NotChecked
from config_audit.rules import Catalog

log = get_logger(__name__)

CRITICAL_FILES = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers")
SECRET_FILES = ("/etc/shadow", "/etc/gshadow")
SECRET_GROUPS = ("root", "shadow")
HOST_KEY_GROUPS = ("root", "ssh_keys")
CONFIG_FILES = ("/etc/ssh/sshd_config", "/etc/crontab", "/etc/profile", "/etc/bash.bashrc",
                "/etc/environment", "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/rc.local")
CONFIG_DIRS = ("/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
               "/etc/cron.monthly", "/etc/profile.d", "/etc/ld.so.conf.d",
               "/etc/systemd/system", "/etc/init.d", "/etc/ssh/sshd_config.d")
TMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
SPECIFIC_WRITABLE = ("LOCAL-CRITICAL-FILE-WRITABLE", "LOCAL-CONFIG-FILE-WRITABLE",
                     "LOCAL-PATH-WRITABLE", "LOCAL-TMP-NO-STICKY")
DEFAULT_PATH = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
SSHD_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
                 "permitemptypasswords": "no"}


@dataclass(frozen=True)
class Baseline:
    suid_known: frozenset[str]
    gtfobins: tuple[str, ...]

    def is_known_suid(self, path: str) -> bool:
        if path in self.suid_known:
            return True
        # pre-/usr-merge layouts: /bin/su is /usr/bin/su
        for prefix in ("/bin/", "/sbin/", "/lib/", "/lib64/"):
            if path.startswith(prefix) and "/usr" + path in self.suid_known:
                return True
        return False

    def gtfobin(self, path: str) -> str | None:
        name = path.rsplit("/", 1)[-1]
        for entry in self.gtfobins:
            if name == entry or (entry in ("python", "perl", "ruby", "lua", "php")
                                 and re.fullmatch(rf"{entry}[0-9.]*", name)):
                return name
        return None


def load_baseline() -> Baseline:
    raw = parse_yaml(bundled_text("local_baseline.yaml"), "local_baseline.yaml")
    return Baseline(frozenset(raw["suid_known"]), tuple(raw["gtfobins_suid"]))


@dataclass
class LocalContext:
    fs: LocalFS
    catalog: Catalog
    owners: Owners
    baseline: Baseline
    scan_dirs: tuple[str, ...]
    max_walk_entries: int
    result: AuditResult = field(default_factory=AuditResult)
    _seen: set[tuple[str, str]] = field(default_factory=set)
    # paths already reported by a specific "writable" rule: the generic
    # world-writable finding from the filesystem walk would only repeat it
    writable_reported: set[str] = field(default_factory=set)

    def add(self, rule_id: str, target: str, evidence: str, **params: str) -> None:
        if (rule_id, target) in self._seen:  # the same file found by two checks
            return
        self._seen.add((rule_id, target))
        if rule_id in SPECIFIC_WRITABLE:
            self.writable_reported.add(target)
        self.result.findings.append(self.catalog.finding(rule_id, target, evidence, **params))

    def skip(self, check: str, target: str, reason: str) -> None:
        self.result.not_checked.append(NotChecked(Area.LOCAL, check, target, reason))

    def stat(self, path: str) -> FileInfo | None:
        try:
            return self.fs.lstat(path)
        except CheckError as exc:
            self.skip(f"{path} permissions", path, str(exc))
            return None


def writers(info: FileInfo, owners: Owners) -> str | None:
    """Who, other than root, can modify this file or directory (None: nobody)."""
    who = []
    if info.uid != 0:
        who.append(f"its owner {owners.user(info.uid)}")  # an owner can always chmod
    if info.perms & stat.S_IWGRP and info.gid != 0:
        who.append(f"group {owners.group(info.gid)}")
    if info.perms & stat.S_IWOTH:
        who.append("every user")
    return ", ".join(who) or None


# --------------------------------------------------------------------------- #
# Account, privilege and configuration files
# --------------------------------------------------------------------------- #
def check_account_files(ctx: LocalContext) -> None:
    for path in (*CRITICAL_FILES, *_children(ctx, "/etc/sudoers.d")):
        info = ctx.stat(path)
        if info is None or info.is_symlink:
            continue
        who = writers(info, ctx.owners)
        if who:
            ctx.add("LOCAL-CRITICAL-FILE-WRITABLE", path, info.ls(ctx.owners), path=path,
                    mode=info.octal, owner=ctx.owners.user(info.uid), who=who)
    sudoers_d = ctx.stat("/etc/sudoers.d")
    if sudoers_d is not None and sudoers_d.is_dir and (who := writers(sudoers_d, ctx.owners)):
        ctx.add("LOCAL-CRITICAL-FILE-WRITABLE", "/etc/sudoers.d", sudoers_d.ls(ctx.owners),
                path="/etc/sudoers.d", mode=sudoers_d.octal,
                owner=ctx.owners.user(sudoers_d.uid), who=who)


def check_secret_files(ctx: LocalContext) -> None:
    for path in SECRET_FILES:
        info = ctx.stat(path)
        if info is None or info.is_symlink:
            continue
        group_reads = info.perms & stat.S_IRGRP and ctx.owners.group(info.gid) not in \
            SECRET_GROUPS
        if info.perms & stat.S_IROTH or group_reads or info.uid != 0:
            ctx.add("LOCAL-SHADOW-READABLE", path, info.ls(ctx.owners), path=path,
                    mode=info.octal)
    for name in _children(ctx, "/etc/ssh"):
        if not re.fullmatch(r"/etc/ssh/ssh_host_\w+_key", name):
            continue
        info = ctx.stat(name)
        if info is None or info.is_symlink:
            continue
        group_reads = info.perms & stat.S_IRGRP and ctx.owners.group(info.gid) not in \
            HOST_KEY_GROUPS
        if info.perms & stat.S_IROTH or group_reads:
            ctx.add("LOCAL-SSH-HOST-KEY-READABLE", name, info.ls(ctx.owners), path=name,
                    mode=info.octal)


def check_config_files(ctx: LocalContext) -> None:
    paths = [*CONFIG_FILES, *CONFIG_DIRS]
    for directory in CONFIG_DIRS:
        paths += _children(ctx, directory)
    for path in paths:
        info = ctx.stat(path)
        if info is None or info.is_symlink:
            continue
        who = writers(info, ctx.owners)
        if who:
            ctx.add("LOCAL-CONFIG-FILE-WRITABLE", path, info.ls(ctx.owners), path=path,
                    mode=info.octal, owner=ctx.owners.user(info.uid), who=who)


def check_tmp_dirs(ctx: LocalContext) -> None:
    for path in TMP_DIRS:
        info = ctx.stat(path)
        if info is None or not info.is_dir:
            continue
        if info.perms & stat.S_IWOTH and not info.perms & stat.S_ISVTX:
            ctx.add("LOCAL-TMP-NO-STICKY", path, info.ls(ctx.owners), path=path)


def check_path_dirs(ctx: LocalContext) -> None:
    for path in path_directories(ctx):
        info = ctx.stat(path)
        if info is None or info.is_symlink or not info.is_dir:
            continue
        who = writers(info, ctx.owners)
        if who:
            ctx.add("LOCAL-PATH-WRITABLE", path, info.ls(ctx.owners), path=path, who=who)


def path_directories(ctx: LocalContext) -> list[str]:
    """The default system PATH, plus PATH from /etc/environment and sudo's secure_path."""
    dirs = list(DEFAULT_PATH)
    for source, pattern in (("/etc/environment", r'^\s*PATH\s*=\s*"?([^"\n]+)"?'),
                            ("/etc/sudoers", r"^\s*Defaults\s+secure_path\s*=\s*\"?([^\"\n]+)")):
        try:
            text = ctx.fs.read_text(source) or ""
        except CheckError:
            continue
        for match in re.finditer(pattern, text, re.M):
            dirs += [d.strip() for d in match[1].split(":") if d.strip().startswith("/")]
    return list(dict.fromkeys(dirs))


# --------------------------------------------------------------------------- #
# Filesystem walk: world-writable files and SUID/SGID binaries
# --------------------------------------------------------------------------- #
def check_filesystem(ctx: LocalContext) -> None:
    for top in ctx.scan_dirs:
        top_info = ctx.stat(top)
        if top_info is None or not top_info.is_dir:  # missing or a /usr-merge symlink
            continue
        try:
            for info in ctx.fs.walk(top, ctx.max_walk_entries):
                _inspect(ctx, info)
        except CheckError as exc:
            ctx.skip(f"Filesystem walk of {top}", top, f"{exc}: the rest was not scanned")
    unreadable = ctx.fs.unreadable
    if unreadable:
        ctx.skip("Unreadable directories", ", ".join(unreadable[:5]) +
                 (f" and {len(unreadable) - 5} more" if len(unreadable) > 5 else ""),
                 f"{len(unreadable)} director{'y' if len(unreadable) == 1 else 'ies'} could "
                 "not be listed (run as root to include them)")


def _inspect(ctx: LocalContext, info: FileInfo) -> None:
    if info.is_symlink:
        return
    already = info.path in ctx.writable_reported
    if info.is_dir:
        if info.perms & stat.S_IWOTH and not info.perms & stat.S_ISVTX and not already:
            ctx.add("LOCAL-WORLD-WRITABLE-DIR-NO-STICKY", info.path, info.ls(ctx.owners),
                    path=info.path)
        return
    if not info.is_file:
        return
    if info.perms & stat.S_IWOTH and not already:
        ctx.add("LOCAL-WORLD-WRITABLE-FILE", info.path, info.ls(ctx.owners), path=info.path)
    bits = [b for b, flag in (("SUID", stat.S_ISUID), ("SGID", stat.S_ISGID))
            if info.perms & flag]
    if not bits:
        return
    bit = "+".join(bits)
    owner = ctx.owners.user(info.uid) if "SUID" in bits else \
        f"group {ctx.owners.group(info.gid)}"
    binary = ctx.baseline.gtfobin(info.path)
    if binary:
        ctx.add("LOCAL-SUID-GTFOBINS", info.path, info.ls(ctx.owners), binary=binary,
                path=info.path, bit=bit, owner=owner)
    elif not ctx.baseline.is_known_suid(info.path):
        ctx.add("LOCAL-SUID-UNUSUAL", info.path, info.ls(ctx.owners), path=info.path,
                bit=bit, owner=owner)


# --------------------------------------------------------------------------- #
# Homes and SSH keys
# --------------------------------------------------------------------------- #
def check_homes(ctx: LocalContext) -> None:
    for user, uid, home in passwd_entries(ctx.fs):
        if not (uid == 0 or uid >= 1000) or home in ("/", "/nonexistent") or \
                not home.startswith(("/home/", "/root")):
            continue  # system accounts: their "homes" are service directories
        info = ctx.stat(home)
        if info is None or not info.is_dir:
            continue
        if info.perms & (stat.S_IROTH | stat.S_IWOTH):
            ctx.add("LOCAL-HOME-WORLD-ACCESSIBLE", home, info.ls(ctx.owners), path=home,
                    mode=info.octal)
        _ssh_files(ctx, user, home)


def _ssh_files(ctx: LocalContext, user: str, home: str) -> None:
    ssh = f"{home.rstrip('/')}/.ssh"
    try:
        names = ctx.fs.listdir(ssh)
    except CheckError as exc:
        ctx.skip(f"SSH files of {user}", ssh, str(exc))
        return
    for name in names:
        path = f"{ssh}/{name}"
        is_private = name.startswith("id_") and not name.endswith(".pub")
        if not (is_private or name == "authorized_keys"):
            continue
        info = ctx.stat(path)
        if info is None or info.is_symlink or not info.is_file:
            continue
        exposed = info.perms & 0o077 if is_private else info.perms & 0o022
        if exposed or info.perms & stat.S_IWOTH:
            ctx.add("LOCAL-SSH-KEY-EXPOSED", path, info.ls(ctx.owners), path=path,
                    mode=info.octal)


# --------------------------------------------------------------------------- #
# sshd and sudo configuration
# --------------------------------------------------------------------------- #
def check_sshd(ctx: LocalContext) -> None:
    try:
        settings, sources = sshd_settings(ctx.fs)
    except CheckError as exc:
        ctx.skip("sshd configuration", "/etc/ssh/sshd_config", str(exc))
        return
    if settings is None:
        return  # no SSH server configured
    target = "/etc/ssh/sshd_config"

    def value(key: str) -> tuple[str, str]:
        if key in settings:
            return settings[key], f"{sources[key]}: {key} {settings[key]}"
        return SSHD_DEFAULTS[key], f"{key} not set: the OpenSSH default is " \
                                   f"{SSHD_DEFAULTS[key]}"

    root_login, evidence = value("permitrootlogin")
    if root_login == "yes":
        ctx.add("LOCAL-SSHD-ROOT-LOGIN", target, evidence, value=root_login)
    password, evidence = value("passwordauthentication")
    if password == "yes":
        ctx.add("LOCAL-SSHD-PASSWORD-AUTH", target, evidence)
    empty, evidence = value("permitemptypasswords")
    if empty == "yes":
        ctx.add("LOCAL-SSHD-EMPTY-PASSWORDS", target, evidence)


def sshd_settings(fs: LocalFS) -> tuple[dict[str, str] | None, dict[str, str]]:
    """Global sshd options as sshd reads them: the FIRST value wins, Include is
    expanded in place, and parsing of global options stops at the first Match."""
    settings: dict[str, str] = {}
    sources: dict[str, str] = {}
    main = fs.read_text("/etc/ssh/sshd_config")
    if main is None:
        return None, sources

    def parse(text: str, origin: str, depth: int) -> bool:
        """False once a Match block starts (the rest is conditional)."""
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            key, value = _split_option(line)
            key = key.lower()
            if key == "match":
                return False
            if key == "include" and depth < 5:
                for pattern in value.split():
                    for path in _glob(fs, pattern):
                        if not parse(fs.read_text(path) or "", path, depth + 1):
                            return False
                continue
            if key not in settings:
                settings[key], sources[key] = value.strip().lower(), origin
        return True

    parse(main, "/etc/ssh/sshd_config", 0)
    return settings, sources


def _split_option(line: str) -> tuple[str, str]:
    """'Key value' or 'Key=value' -> (key, value)."""
    match = re.match(r"([^\s=]+)(?:\s*=\s*|\s+)(.*)", line)
    if not match:
        return line, ""
    return match[1], match[2]


def _glob(fs: LocalFS, pattern: str) -> list[str]:
    """sshd Include: relative paths are under /etc/ssh; '*' globs are supported."""
    if not pattern.startswith("/"):
        pattern = f"/etc/ssh/{pattern}"
    directory, _, name = pattern.rpartition("/")
    if "*" not in name and "?" not in name:
        return [pattern]
    regex = re.compile("^" + re.escape(name).replace(r"\*", ".*").replace(r"\?", ".") + "$")
    return [f"{directory}/{n}" for n in fs.listdir(directory) if regex.match(n)]


def check_sudoers(ctx: LocalContext) -> None:
    for path in ("/etc/sudoers", *_children(ctx, "/etc/sudoers.d")):
        try:
            text = ctx.fs.read_text(path)
        except CheckError as exc:
            ctx.skip("sudo rules", path, f"{exc} (run as root to check sudo rules)")
            continue
        if text is None:
            continue
        for entry in sudo_nopasswd_all(text):
            ctx.add("LOCAL-SUDO-NOPASSWD-ALL", f"{path}: {entry}", f"{path}: {entry}",
                    entry=entry, path=path)


def sudo_nopasswd_all(text: str) -> list[str]:
    """User specifications that run ALL commands with NOPASSWD."""
    joined = re.sub(r"\\\n", " ", text)  # backslash continues a line
    entries = []
    for raw in joined.splitlines():
        line = raw.split("#", 1)[0].strip()  # also drops "#includedir" directives
        if not line or line.startswith(("Defaults", "Cmnd_Alias", "User_Alias", "Host_Alias",
                                        "Runas_Alias")):
            continue
        match = re.search(r"NOPASSWD\s*:\s*(.+)$", line)
        if match and re.search(r"(^|[\s,:])ALL\s*($|,)", match[1].split("PASSWD:")[0]):
            entries.append(" ".join(line.split()))
    return entries


def _children(ctx: LocalContext, directory: str) -> Iterable[str]:
    try:
        return [f"{directory}/{n}" for n in ctx.fs.listdir(directory)]
    except CheckError as exc:
        ctx.skip(f"{directory} contents", directory, str(exc))
        return []

"""The local Linux audit on an in-memory filesystem: one weakness at a time."""

from __future__ import annotations

from dataclasses import replace

import pytest

from config_audit.config import LocalSettings, load_config
from config_audit.local import checks
from config_audit.local.audit import audit_local
from config_audit.models import AuditResult
from tests.fakefs import KALI, ROOT, FakeFS, standard_system


@pytest.fixture()
def settings() -> LocalSettings:
    return load_config(search_user_config=False).local


def run(fs: FakeFS, settings: LocalSettings) -> AuditResult:
    return audit_local(fs, settings)


def found(fs: FakeFS, settings: LocalSettings) -> list[tuple[str, str]]:
    return [(f.id, f.target) for f in run(fs, settings).findings]


def test_hardened_system_has_no_findings(settings: LocalSettings) -> None:
    result = run(standard_system(), settings)
    assert result.findings == []
    assert result.not_checked == []


# --------------------------------------------------------------------------- #
# Account files and secrets
# --------------------------------------------------------------------------- #
def test_world_readable_shadow_is_critical(settings: LocalSettings) -> None:
    fs = standard_system().chmod("/etc/shadow", 0o644)
    [f] = run(fs, settings).findings
    assert (f.id, f.severity.value) == ("LOCAL-SHADOW-READABLE", "critical")
    assert f.evidence == "-rw-r--r-- root:shadow /etc/shadow"
    assert f.fix["shell"] == "chown root:shadow /etc/shadow\nchmod 640 /etc/shadow"


def test_shadow_readable_by_another_group(settings: LocalSettings) -> None:
    fs = standard_system().chmod("/etc/shadow", 0o640, gid=KALI)
    assert found(fs, settings) == [("LOCAL-SHADOW-READABLE", "/etc/shadow")]


@pytest.mark.parametrize(("path", "perms", "uid", "gid", "who"), [
    ("/etc/passwd", 0o646, ROOT, ROOT, "every user"),
    ("/etc/sudoers", 0o460, ROOT, KALI, "group kali"),
    ("/etc/group", 0o444, KALI, ROOT, "its owner kali"),  # an owner can always chmod
])
def test_critical_files_writable(settings: LocalSettings, path: str, perms: int, uid: int,
                                 gid: int, who: str) -> None:
    fs = standard_system().chmod(path, perms, uid, gid)
    [f] = run(fs, settings).findings
    assert (f.id, f.params["who"]) == ("LOCAL-CRITICAL-FILE-WRITABLE", who)


def test_group_write_by_root_group_is_fine(settings: LocalSettings) -> None:
    fs = standard_system().chmod("/etc/passwd", 0o664)  # root:root 664
    assert found(fs, settings) == []


def test_sudoers_d_writable(settings: LocalSettings) -> None:
    fs = standard_system().chmod("/etc/sudoers.d", 0o777)
    assert ("LOCAL-CRITICAL-FILE-WRITABLE", "/etc/sudoers.d") in found(fs, settings)
    fs = standard_system().file("/etc/sudoers.d/dev", 0o666)
    assert found(fs, settings) == [("LOCAL-CRITICAL-FILE-WRITABLE", "/etc/sudoers.d/dev")]


def test_ssh_host_keys(settings: LocalSettings) -> None:
    fs = standard_system().chmod("/etc/ssh/ssh_host_ed25519_key", 0o644)
    assert found(fs, settings) == [("LOCAL-SSH-HOST-KEY-READABLE",
                                    "/etc/ssh/ssh_host_ed25519_key")]
    rhel = standard_system().chmod("/etc/ssh/ssh_host_ed25519_key", 0o640, gid=996)  # ssh_keys
    assert found(rhel, settings) == []


# --------------------------------------------------------------------------- #
# Configuration, temporary dirs, PATH
# --------------------------------------------------------------------------- #
def test_config_files_and_dirs_writable(settings: LocalSettings) -> None:
    fs = standard_system().chmod("/etc/crontab", 0o666).chmod("/etc/cron.d", 0o775, gid=KALI)
    fs.file("/etc/profile.d/evil.sh", 0o644, KALI, KALI)
    assert found(fs, settings) == [
        ("LOCAL-CONFIG-FILE-WRITABLE", "/etc/crontab"),
        ("LOCAL-CONFIG-FILE-WRITABLE", "/etc/cron.d"),
        ("LOCAL-CONFIG-FILE-WRITABLE", "/etc/profile.d/evil.sh"),
    ]  # not again as "world-writable file" when the /etc walk meets /etc/crontab


def test_symlinks_are_ignored(settings: LocalSettings) -> None:
    fs = standard_system().link("/etc/cron.d/link-to-anything")
    assert found(fs, settings) == []  # a link's 0777 mode means nothing


@pytest.mark.parametrize("path", ["/tmp", "/var/tmp", "/dev/shm"])
def test_tmp_without_sticky_bit(settings: LocalSettings, path: str) -> None:
    fs = standard_system().chmod(path, 0o777)
    assert ("LOCAL-TMP-NO-STICKY", path) in found(fs, settings)


def test_writable_path_directories(settings: LocalSettings) -> None:
    fs = standard_system().chmod("/usr/local/bin", 0o777)
    result = found(fs, settings)
    assert ("LOCAL-PATH-WRITABLE", "/usr/local/bin") in result
    # directories listed in /etc/environment or sudo's secure_path count too
    fs = standard_system().dir("/opt/tools/bin", 0o775, KALI, KALI)
    fs.file("/etc/environment", content='PATH="/opt/tools/bin:/usr/bin"\n')
    assert ("LOCAL-PATH-WRITABLE", "/opt/tools/bin") in found(fs, settings)


# --------------------------------------------------------------------------- #
# Filesystem walk
# --------------------------------------------------------------------------- #
def test_suid_classification(settings: LocalSettings) -> None:
    fs = standard_system()
    fs.file("/usr/bin/find", 0o4755)  # GTFOBins: critical
    fs.file("/usr/bin/python3.11", 0o4755)  # matches "python" by prefix
    fs.file("/usr/local/bin/backup", 0o4750)  # unknown: unusual
    fs.file("/usr/bin/vim.basic", 0o2755, gid=KALI)  # SGID GTFOBin
    result = {f.target: f for f in run(fs, settings).findings}
    assert result["/usr/bin/find"].id == "LOCAL-SUID-GTFOBINS"
    assert result["/usr/bin/find"].title == \
        "SUID/SGID find can be abused to get a root shell (/usr/bin/find)"
    assert result["/usr/bin/python3.11"].params["binary"] == "python3.11"
    assert result["/usr/bin/vim.basic"].params == {
        "binary": "vim.basic", "path": "/usr/bin/vim.basic", "bit": "SGID",
        "owner": "group kali"}
    assert (result["/usr/local/bin/backup"].id, result["/usr/local/bin/backup"].severity.value) \
        == ("LOCAL-SUID-UNUSUAL", "medium")
    assert len(result) == 3 + 1  # passwd/sudo/crontab are in the baseline


def test_known_suid_matches_pre_usr_merge_paths() -> None:
    baseline = checks.load_baseline()
    assert baseline.is_known_suid("/bin/su") and baseline.is_known_suid("/usr/bin/su")
    assert not baseline.is_known_suid("/opt/su")
    assert baseline.gtfobin("/usr/bin/perl5.36") == "perl5.36"
    assert baseline.gtfobin("/usr/bin/pythonista") is None  # prefix needs digits/dots only


def test_world_writable_files_and_dirs(settings: LocalSettings) -> None:
    fs = standard_system().file("/usr/lib/app/hook.sh", 0o777).dir("/opt/shared", 0o777)
    fs.dir("/opt/drop", 0o1777)  # sticky: allowed
    assert found(fs, settings) == [("LOCAL-WORLD-WRITABLE-FILE", "/usr/lib/app/hook.sh"),
                                   ("LOCAL-WORLD-WRITABLE-DIR-NO-STICKY", "/opt/shared")]


def test_walk_limits_and_unreadable_dirs(settings: LocalSettings) -> None:
    fs = standard_system()
    fs.denied.add("/usr/bin")
    result = run(fs, replace(settings, max_walk_entries=5))
    reasons = {n.check: n.reason for n in result.not_checked}
    assert "more than 5 entries under /etc" in reasons["Filesystem walk of /etc"]
    assert reasons["Unreadable directories"].startswith("1 directory could not be listed")


def test_walk_skips_pseudo_filesystems(settings: LocalSettings) -> None:
    fs = standard_system().file("/proc/1/environ", 0o777)
    assert found(fs, replace(settings, scan_dirs=("/",))) == []


# --------------------------------------------------------------------------- #
# Homes and SSH keys
# --------------------------------------------------------------------------- #
def test_homes_and_ssh_keys(settings: LocalSettings) -> None:
    fs = standard_system().chmod("/home/kali", 0o755)
    fs.chmod("/home/kali/.ssh/id_ed25519", 0o644).chmod("/home/kali/.ssh/authorized_keys",
                                                        0o664)
    assert found(fs, settings) == [
        ("LOCAL-HOME-WORLD-ACCESSIBLE", "/home/kali"),
        ("LOCAL-SSH-KEY-EXPOSED", "/home/kali/.ssh/authorized_keys"),
        ("LOCAL-SSH-KEY-EXPOSED", "/home/kali/.ssh/id_ed25519"),
    ]


def test_home_traversal_only_and_system_accounts(settings: LocalSettings) -> None:
    fs = standard_system().chmod("/home/kali", 0o751)  # o+x only: traversal, not listing
    fs.dir("/var/www", 0o777)  # www-data's "home": a service dir, not a user home
    assert found(fs, settings) == []


def test_unreadable_root_ssh_is_not_checked(settings: LocalSettings) -> None:
    fs = standard_system()
    fs.denied.add("/root/.ssh")
    result = run(fs, settings)
    assert result.findings == []
    assert [n.check for n in result.not_checked] == ["SSH files of root"]


# --------------------------------------------------------------------------- #
# sshd and sudo
# --------------------------------------------------------------------------- #
def test_sshd_defaults_are_evaluated(settings: LocalSettings) -> None:
    fs = standard_system().file("/etc/ssh/sshd_config", content="Port 22\n")
    [f] = run(fs, settings).findings
    assert f.id == "LOCAL-SSHD-PASSWORD-AUTH"  # OpenSSH defaults to yes
    assert f.evidence == "passwordauthentication not set: the OpenSSH default is yes"


def test_sshd_first_value_wins_and_includes(settings: LocalSettings) -> None:
    fs = standard_system()
    fs.file("/etc/ssh/sshd_config.d/50-cloud.conf",
            content="PermitRootLogin yes\nPasswordAuthentication yes\n")
    result = run(fs, settings).findings
    # the Include comes first in sshd_config, so its values win over the later "no"
    assert [(f.id, f.evidence) for f in result] == [
        ("LOCAL-SSHD-ROOT-LOGIN", "/etc/ssh/sshd_config.d/50-cloud.conf: permitrootlogin yes"),
        ("LOCAL-SSHD-PASSWORD-AUTH",
         "/etc/ssh/sshd_config.d/50-cloud.conf: passwordauthentication yes"),
    ]


def test_sshd_match_blocks_are_not_global(settings: LocalSettings) -> None:
    fs = standard_system().file("/etc/ssh/sshd_config", content=(
        "PasswordAuthentication=no\nPermitEmptyPasswords YES\n"
        "Match User backup\n  PermitRootLogin yes\n"))
    assert found(fs, settings) == [("LOCAL-SSHD-EMPTY-PASSWORDS", "/etc/ssh/sshd_config")]


def test_no_sshd_config_means_no_ssh_server(settings: LocalSettings) -> None:
    fs = standard_system()
    del fs.entries["/etc/ssh/sshd_config"]
    assert found(fs, settings) == []


def test_sudo_nopasswd_all(settings: LocalSettings) -> None:
    fs = standard_system().file("/etc/sudoers.d/kali", 0o440,
                                content="kali ALL=(ALL:ALL) NOPASSWD: ALL\n")
    [f] = run(fs, settings).findings
    assert f.id == "LOCAL-SUDO-NOPASSWD-ALL"
    assert f.params == {"entry": "kali ALL=(ALL:ALL) NOPASSWD: ALL",
                        "path": "/etc/sudoers.d/kali"}


@pytest.mark.parametrize(("line", "reported"), [
    ("kali ALL=(ALL) NOPASSWD: ALL", True),
    ("%admins ALL = (root) NOPASSWD:ALL", True),
    ("deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app, \\\n    ALL", True),
    ("deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app", False),
    ("deploy ALL=(root) NOPASSWD: /usr/bin/ls, PASSWD: ALL", False),
    ("# kali ALL=(ALL) NOPASSWD: ALL", False),
    ("Defaults:kali !authenticate", False),
    ("kali ALL=(ALL) ALL", False),
])
def test_sudo_rule_parsing(line: str, reported: bool) -> None:
    assert bool(checks.sudo_nopasswd_all(line + "\n")) is reported


def test_unreadable_sudoers_is_not_checked(settings: LocalSettings) -> None:
    fs = standard_system()
    fs.denied |= {"/etc/sudoers", "/etc/sudoers.d"}
    result = run(fs, settings)
    reasons = {(n.check, n.target): n.reason for n in result.not_checked}
    assert "run as root to check sudo rules" in reasons[("sudo rules", "/etc/sudoers")]
    assert ("/etc/sudoers.d contents", "/etc/sudoers.d") in reasons


def test_sshd_relative_include_and_match_inside_include(settings: LocalSettings) -> None:
    fs = standard_system().file("/etc/ssh/sshd_config", content=(
        "PasswordAuthentication no\nInclude extra.conf\n"))
    # a relative Include is under /etc/ssh; "Banner" without a value is ignored; what
    # follows Match only applies to matching connections, so it is not global.
    # (Whether a Match inside an included file also covers the parent's later lines
    # is not asserted here: to confirm on Kali with `sshd -T`.)
    fs.file("/etc/ssh/extra.conf", content="Banner\nMatch Address 10.0.0.0/8\n"
                                           "  PermitRootLogin yes\n")
    assert run(fs, settings).findings == []


def test_unreadable_sshd_config_is_not_checked(settings: LocalSettings) -> None:
    fs = standard_system()
    fs.denied.add("/etc/ssh/sshd_config")
    result = run(fs, settings)
    assert ("sshd configuration", "/etc/ssh/sshd_config") in \
        [(n.check, n.target) for n in result.not_checked]


def test_stat_errors_are_not_checked(settings: LocalSettings) -> None:
    fs = standard_system()
    fs.stat_denied.add("/etc/shadow")
    fs.denied.add("/etc/environment")  # PATH sources that cannot be read are skipped
    result = run(fs, settings)
    assert result.findings == []
    assert ("/etc/shadow permissions", "/etc/shadow") in \
        [(n.check, n.target) for n in result.not_checked]

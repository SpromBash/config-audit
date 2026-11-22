"""The local Linux audit: run every check against a read-only filesystem."""

from __future__ import annotations

from collections.abc import Callable

from config_audit.config import LocalSettings
from config_audit.errors import CheckError
from config_audit.local import checks
from config_audit.local.fs import LocalFS, load_owners
from config_audit.log import get_logger
from config_audit.models import AuditResult
from config_audit.rules import Catalog, default_catalog

log = get_logger(__name__)

CHECKS: tuple[tuple[str, Callable[[checks.LocalContext], None]], ...] = (
    ("account and sudoers files", checks.check_account_files),
    ("password hashes and SSH host keys", checks.check_secret_files),
    ("privileged configuration", checks.check_config_files),
    ("temporary directories", checks.check_tmp_dirs),
    ("PATH directories", checks.check_path_dirs),
    ("world-writable files and SUID/SGID binaries", checks.check_filesystem),
    ("home directories and SSH keys", checks.check_homes),
    ("sshd configuration", checks.check_sshd),
    ("sudo rules", checks.check_sudoers),
)


def audit_local(fs: LocalFS, settings: LocalSettings,
                catalog: Catalog | None = None) -> AuditResult:
    ctx = checks.LocalContext(
        fs=fs, catalog=catalog or default_catalog(), owners=load_owners(fs),
        baseline=checks.load_baseline(), scan_dirs=settings.scan_dirs,
        max_walk_entries=settings.max_walk_entries)
    for name, check in CHECKS:
        log.info("Local: %s", name)
        try:
            check(ctx)
        except CheckError as exc:  # each check records its own gaps; this is a backstop
            ctx.skip(name, fs.label, str(exc))
    return ctx.result

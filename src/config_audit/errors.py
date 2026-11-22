"""Exception hierarchy.

Expected, user-facing failures subclass :class:`ConfigAuditError` and carry an
``exit_code``; the CLI turns them into a clean message and that exit code. The
codes are part of the interface (scripts and CI rely on them):

====  ==============================================================
0     audit finished (and nothing at or above ``--fail-on``)
1     unexpected error
2     invalid configuration, option or target
3     an external tool that was explicitly requested is not installed
4     target not authorised (not in ``scope`` and no ``--authorized``)
5     target unreachable: nothing could be audited
6     findings at or above ``--fail-on``
130   interrupted with Ctrl+C
====  ==============================================================

:class:`CheckError` is different: it is raised *inside* one check (one HTTP
request, one TLS handshake, one unreadable file) and never stops the audit. The
check is reported as "not checked" with the reason, and the rest carry on.
"""

from __future__ import annotations


class ConfigAuditError(Exception):
    """Base class for expected, user-facing errors."""

    exit_code: int = 1


class ConfigError(ConfigAuditError):
    """The YAML configuration (or a command-line option) is invalid."""

    exit_code = 2


class InvalidTargetError(ConfigAuditError):
    """The target given by the user is not a valid URL or host[:port]."""

    exit_code = 2


class ToolNotFoundError(ConfigAuditError):
    """An external tool was explicitly requested (e.g. --engine nmap) but is not installed."""

    exit_code = 3


class ScopeError(ConfigAuditError):
    """The target is not in the authorised scope and --authorized was not given."""

    exit_code = 4


class TargetUnreachableError(ConfigAuditError):
    """The target did not answer at all: nothing to audit."""

    exit_code = 5


class FailOnError(ConfigAuditError):
    """The audit found something at or above the --fail-on severity."""

    exit_code = 6


class CheckError(Exception):
    """One check could not run; reported as 'not checked', the audit goes on.

    Not a ConfigAuditError on purpose: the auditors handle it, not the CLI.
    """

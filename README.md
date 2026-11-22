# config-audit

Read-only security **configuration audit** for systems you are authorised to
test. It checks three things and reports each weakness with its **severity** and
**how to fix it**, ready to paste:

- **HTTP security headers**: HSTS, a real CSP analysis, clickjacking, nosniff,
  Referrer/Permissions-Policy, COOP, cookie flags, CORS reflection, version
  disclosure, HTTP → HTTPS redirect.
- **TLS**: accepted protocols (SSLv3 … TLS 1.3), weak cipher suites, forward
  secrecy, and the certificate (expired, expiring, self-signed, wrong name,
  untrusted chain, weak key, SHA-1).
- **Local Linux permissions**: password hashes, account and sudoers files,
  cron/systemd/profile files, SUID/SGID binaries (GTFOBins), world-writable
  files, writable PATH, `/tmp`, home directories and SSH keys, `sshd_config`,
  `sudo NOPASSWD: ALL`.

```bash
config-audit all https://app.example.com --fail-on high   # headers + TLS of one host
config-audit tls 192.0.2.10:8443 --servername app.example.com
sudo config-audit local                                   # this Linux machine
config-audit rules --show TLS-PROTOCOL-LEGACY             # what a rule means and how to fix it
```

> [!IMPORTANT]
> **Ethical scope.** Use config-audit only on systems you are **authorised to
> audit**: your own servers and labs, Hack The Box / CTF machines, or a client's
> systems under a signed engagement. It **only reads and reports**: HTTP uses
> `GET`/`HEAD` and nothing else, TLS only performs handshakes, and the local
> audit never writes, deletes or changes a permission. No exploitation, no
> brute force, no evasion, no denial of service. See [Safeguards](#safeguards).

---

## Contents

- [Safeguards](#safeguards)
- [Installation](#installation)
- [Usage](#usage)
- [What is checked](#what-is-checked)
- [Reports](#reports)
- [Integration with pentest-report](#integration-with-pentest-report)
- [Configuration](#configuration)
- [Exit codes](#exit-codes)
- [Development](#development)
- [Architecture](#architecture)
- [Verification status](#verification-status)
- [What this project demonstrates](#what-this-project-demonstrates)
- [License](#license)

## Safeguards

Enforced in code, each one with tests:

| Safeguard | How |
|---|---|
| **Explicit authorisation** | HTTP and TLS targets must match `scope` in your config (hostname incl. subdomains, IP or CIDR) or you pass `--authorized`; otherwise exit code 4 with nothing sent and nothing written. The network clients **cannot be built** without the `Authorization` object only the gate produces. DNS is never resolved to decide. |
| **HTTP is read-only** | Only `GET` and `HEAD` (anything else raises before a socket opens), only to the authorised host (redirects elsewhere are reported, not followed), a hard budget of 20 requests, bounded body reads, an honest User-Agent. A full HTTP audit sends about 4 requests. |
| **TLS is handshakes only** | No application data; a budget of 16 handshakes per endpoint (about 13 needed). The optional nmap engine runs with an argv list (never a shell) and a timeout. |
| **The local audit cannot write** | Checks only see a read-only filesystem interface: `lstat`, read-only `open` with `O_NOFOLLOW`, no symlink is ever followed, `/proc`, `/sys`, `/dev`, `/run` are skipped. Proven twice in tests: the source is scanned for any writing call, and a full audit over a real tree with every writing function trapped leaves it byte-for-byte identical. |
| **Honest results** | What could not be checked (a port that does not answer, a file only root can read, a cipher the local OpenSSL cannot offer) is reported as **not checked** with the reason, never as passed. |
| **Safe with hostile targets** | Header values, cookie names and certificate fields are untrusted: escaped in Markdown, shown inside code blocks whose fence the content cannot close. Cookie values are masked (`PHPSESSID=***`); `--header` values are masked in logs. |

## Installation

Python 3.10+. Network audits run anywhere; the local audit needs Linux.
Designed for **Kali Linux / Parrot OS**.

```bash
pipx install git+https://github.com/SPROMbash/config-audit.git
sudo apt install nmap            # optional: full TLS cipher enumeration
config-audit tools               # what can be tested here

# for development
git clone https://github.com/SPROMbash/config-audit.git && cd config-audit
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
# HTTP headers of a page (a bare host means https://host/)
config-audit http app.example.com
config-audit http https://app.example.com/login -H "Cookie: session=..."   # authenticated page

# TLS of an endpoint
config-audit tls app.example.com                      # port 443
config-audit tls 192.0.2.10:8443 --servername app.example.com
config-audit tls app.example.com --engine nmap        # full enumeration (Kali)

# both for one host
config-audit all https://app.example.com -f md,json,pentest-report

# the local Linux system (as root to read everything), or a mounted image
sudo config-audit local
sudo config-audit local --root /mnt/disk

# in CI: fail if anything high or worse
config-audit all https://staging.example.com --fail-on high

# rules, tools, configuration
config-audit rules --area tls
config-audit rules --show HTTP-CSP-UNSAFE-INLINE
config-audit config
```

A target outside your `scope` needs `--authorized`. Real output (abridged: long
reasons are cut by the console table), from a local HTTPS test server with four
deliberate weaknesses:

```text
SEVERITY  RULE                               TARGET                       TITLE
high      TLS-CERT-SELF-SIGNED               127.0.0.1:49436              Self-signed certificate
medium    HTTP-CSP-UNSAFE-INLINE             https://127.0.0.1:49436/     CSP allows inline scripts ('unsafe-inline' in default-src)
low       HTTP-HSTS-NO-SUBDOMAINS            https://127.0.0.1:49436/     HSTS does not include subdomains
low       HTTP-HSTS-SHORT                    https://127.0.0.1:49436/     HSTS max-age is too short (300 seconds)

4 finding(s): 1 high, 1 medium, 2 low

Not checked (6):
  - [http] HTTP to HTTPS redirect: plain HTTP is not reachable (GET http://127.0.0.1/ failed: ...
  - [tls] SSLv3 support: the local OpenSSL refused to offer it (NO_PROTOCOLS_AVAILABLE); run with --engine nmap on Kali fo...
  - [tls] RC4 cipher suites: the local OpenSSL (OpenSSL 3.0.16 11 Feb 2025) has no cipher suites for 'RC4:@SECLEVEL=0'; run wi...
  ...
```

## What is checked

56 rules (26 HTTP, 14 TLS, 16 local), defined as data in
[`rules.yaml`](src/config_audit/data/rules.yaml). Each has a severity, an
explanation, a remediation, fix snippets (nginx, Apache, shell, `sshd_config`,
sudoers) and references (OWASP, MDN, Mozilla, RFCs, GTFOBins). The full list:
**[docs/rules.md](docs/rules.md)**, or `config-audit rules`.

Criteria chosen to avoid false positives, each covered by a test:

- **CSP** is analysed as browsers apply it: `script-src` falls back to
  `default-src`, `base-uri` and `frame-ancestors` do not; `'unsafe-inline'` next
  to a nonce, hash or `'strict-dynamic'` is ignored by modern browsers and not
  reported; several policies are all enforced, so only what every one allows is
  reported. A `<meta>` CSP counts, except for framing.
- **A redirect to another host** (e.g. to `www.`) is not judged as a page: no
  "missing CSP" on a 301.
- **Cookies**: HttpOnly is required only on session-like names; deletions
  (`Max-Age=0`) are ignored.
- **TLS**: "the server refused" is never confused with "the local OpenSSL cannot
  offer it". A certificate is self-signed only if its own signature verifies
  (same names are not enough); host names are matched like browsers do (SANs
  only, one-label wildcards).
- **Local**: `shadow` readable by the `shadow` group (Debian) and host keys by
  `ssh_keys` (RHEL) are distribution defaults; symlink modes are ignored; a
  non-root owner counts as a writer (an owner can `chmod`); in `sshd_config` the
  first value wins and unset options take the OpenSSH default; a file reported as
  a writable critical file is not reported again as "world-writable".

**TLS engines.** The native engine uses Python's `ssl`. OpenSSL 3 cannot offer
SSLv3, RC4, 3DES, DES or EXPORT suites, so those are *not checked* natively;
`--engine nmap` (default `auto`: nmap if installed) runs nmap's
`ssl-enum-ciphers` for a full enumeration. The certificate is always analysed
natively.

## Reports

Every audit prints a console summary and writes, to `output_dir` (`-o`):

| Format (`-f`) | File | For |
|---|---|---|
| `md` | `config-audit-<target>-<time>.md` | People: summary, findings with evidence and ready-to-paste fixes, what was not checked |
| `json` | `….json` (`config-audit/report@1`) | Scripts: every finding with id, severity, evidence, fix, references |
| `pentest-report` | `….pentest-report.json` | [pentest-report](https://github.com/SPROMbash/pentest-report) import |

Files are written atomically, UTF-8 with LF line endings. `--fail-on` is
applied after they are on disk.

## Integration with pentest-report

```bash
config-audit all https://app.example.com -f pentest-report -o scans/
cd my-engagement && pentest-report import ../scans/config-audit-*.pentest-report.json
```

The export follows pentest-report's `pentest-report/finding@1` contract: only
its fields, a stable `source_id` per weakness and target (importing a later
audit adds only what is new), evidence as a code block, the fix snippets in the
remediation, and target-controlled text escaped. Verified by importing into the
real pentest-report.

## Configuration

Optional. `~/.config/config-audit/config.yaml` (or `-c file.yaml`) is merged
over the [defaults](src/config_audit/data/default_config.yaml); write only what
you change. Unknown keys and invalid values are rejected with the exact key.

```yaml
scope: [example.com, 10.10.11.0/24]   # targets you may audit without --authorized
output_dir: ~/audits
http:
  max_requests: 20
tls:
  engine: auto                         # auto | native | nmap
  ca_file: ~/lab-ca.pem                # trust your internal CA
  expiry_warning_days: 30
local:
  scan_dirs: [/etc, /usr, /opt]        # walked for SUID and world-writable files
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Audit finished (nothing at or above `--fail-on`) |
| 1 | Unexpected error (details with `-v`) |
| 2 | Invalid configuration, option or target |
| 3 | An external tool that was explicitly requested is not installed (`--engine nmap`) |
| 4 | Target not authorised (not in `scope`, no `--authorized`) |
| 5 | Target unreachable: nothing could be audited |
| 6 | Findings at or above `--fail-on` (the reports are written) |
| 130 | Interrupted with Ctrl+C |

## Development

```bash
pytest                                     # no internet, no nmap, no root needed
pytest --cov=config_audit --cov-branch     # 98% line + branch coverage
mypy                                       # strict, checked as Linux / Python 3.10
ruff check src tests
python -m build && twine check dist/*      # build and validate (never uploaded)
```

**No test uses the internet or an external tool.** HTTP is mocked with
[respx](https://lundberg.github.io/respx/) (an unmocked request fails the test),
plus a real HTTP server on 127.0.0.1; TLS is tested against **real TLS servers on
127.0.0.1** with certificates generated on the fly (expired, self-signed, wrong
name, unknown CA, RSA 1024, legacy protocols, static RSA); nmap is replaced by
recorded XML; the local audit runs on an in-memory filesystem with any owners
and modes, so Linux permission logic is tested on any OS. The key safeguards
(GET/HEAD only, host boundary, request budget, read-only local audit) and the
main false-positive criteria were also checked by breaking them on purpose and
watching a test fail. The
documentation is tested too: every command written here must exist, links must
resolve, and the rule counts and exit codes must match the code.

## Architecture

```text
src/config_audit/
├── cli.py              Typer commands; errors -> messages and exit codes
├── runner.py           authorise -> audit -> report (the gate runs first)
├── config.py           YAML layers -> strictly validated frozen dataclasses
├── target.py           URL / host:port parsing, scope (host, IP, CIDR), authorize()
├── models.py           Severity, Rule, Finding, NotChecked, Report
├── rules.py            catalog loader and validator (placeholders, fixes, refs)
├── http/               client (GET/HEAD, budget) · csp · cookies · headers · audit
├── tls/                probe (handshakes) · certificate · nmap · audit
├── local/              fs (read-only, injectable) · checks · audit
├── report/             console · markdown · exports (JSON, pentest-report) · writer
└── data/               default_config · rules (56) · local_baseline (SUID, GTFOBins)
```

## Verification status

Being explicit about what has and has not been verified:

- ✅ The installed command end to end against **real HTTP and HTTPS servers on
  127.0.0.1**: exactly the planted weaknesses, exit code 4 out of scope, 6 with
  `--fail-on`.
- ✅ The native TLS engine against real TLS servers in a dozen configurations.
- ✅ The pentest-report export imported with the **real pentest-report**:
  findings imported, re-import adds nothing, the report shows the fixes.
- ✅ All logic with a hermetic test suite (98% coverage).
- ⚠️ **nmap**: the `ssl-enum-ciphers` XML fixtures follow the structure of the
  script's source code but are not captured from a real run. To do on Kali: run
  it against a lab host and replace the fixtures.
- ⚠️ **The local audit has not run on a real Linux system yet**: tested on an
  in-memory filesystem and on a real directory tree under Windows (no real
  modes). To do on Kali: run it as a user and as root; the symlink test (skipped
  on Windows) and `PermissionError` paths run there; compare `sshd_config`
  results with `sshd -T`.

## What this project demonstrates

- **Security tooling with guardrails by design**: an authorisation object the
  network clients require, read-only HTTP enforced in the client, handshake and
  request budgets, a local audit that is read-only by construction and proven so.
- **Protocol knowledge applied carefully**: CSP evaluated like a browser, TLS
  probing that separates "refused" from "cannot test", certificate checks per
  RFC 6125, sshd's first-value-wins semantics.
- **Accuracy over noise**: a hardened target yields zero findings in every area;
  "not checked" is a first-class result.
- **Testability**: real local TLS and HTTP servers, an injectable filesystem,
  recorded tool output, safeguards checked by breaking them on purpose, tests
  that keep the docs honest.
- **Integration by contract**: versioned JSON output and a verified
  pentest-report export.
- **Clean packaging**: `pyproject.toml` (hatchling), `src/` layout, typed
  (`py.typed`), console entry point, PyPI-ready metadata.

## License

[MIT](LICENSE) © 2026 SpromBash

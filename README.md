<p align="center">
  <img src="docs/icon.png" alt="cups-support-bundle icon" width="96" height="96">
</p>

# cups-support-bundle

**One command to collect a useful CUPS support report, without sharing your whole network.**

[![CI](https://github.com/htsecurity/cups-support-bundle/actions/workflows/ci.yml/badge.svg)](https://github.com/htsecurity/cups-support-bundle/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

`cups-support-bundle` gathers CUPS configuration, queues, services, logs and printer
discovery data into a `.tar.gz` archive. It replaces IP addresses, host names, MAC
addresses, UUIDs, serial numbers, credentials, email addresses and local user/host
names before writing the archive.

It is read-only, does not need root and never sends a print job.

<p align="center">
  <img src="docs/terminal.png" alt="cups-support-bundle creating a sanitized archive" width="820">
</p>

## Why

Reporting a Linux printing bug usually means running many commands and attaching
logs one by one. Those files often contain private network details. This tool makes
the useful part easy and the private part smaller.

It is especially useful for CUPS, OpenPrinting, distribution and printer-driver bug
reports.

## Install

With [uv](https://docs.astral.sh/uv/):

```sh
uv tool install git+https://github.com/htsecurity/cups-support-bundle.git
```

Or with pipx:

```sh
pipx install git+https://github.com/htsecurity/cups-support-bundle.git
```

Python 3.10+ and a standard CUPS client installation are recommended. Missing
commands and unreadable files are recorded in the manifest instead of stopping the
whole report.

## Usage

```sh
cups-support-bundle
```

This creates `cups-support-YYYYMMDD-HHMMSS.tar.gz` and a `.sha256` checksum in the
current directory.

Choose a path or include more log lines:

```sh
cups-support-bundle ~/Desktop/my-printer-issue.tar.gz
cups-support-bundle --log-lines 1500
```

JSON summary for scripts:

```sh
cups-support-bundle --json
```

Replace an existing archive:

```sh
cups-support-bundle --force ./support.tar.gz
```

### Example summary

```text
Created /home/user/cups-support-20261202-223000.tar.gz
SHA-256: 920f6cebb5a510f3a6245d679ef50428ec1d9d95a4c4db17666e6f18910602f3
16 files · 14 commands · 8 redactions
Skipped 2 unavailable files/commands.
Review the archive before sharing it publicly.
```

## What goes into the archive

| Path | Contents |
| --- | --- |
| `system/` | OS, kernel, CUPS version and relevant packages |
| `cups/` | `lpstat`, `lpinfo`, `cupsctl` and per-queue options |
| `network/ippfind.txt` | DNS-SD/IPP discovery information |
| `services/` | Status of CUPS, Avahi and ipp-usb when available |
| `logs/` | CUPS error log and journal excerpt |
| `config/` | CUPS configuration files that are readable |
| `manifest.json` | File list, command results, skipped items and redaction count |
| `README.txt` | Privacy and sharing notes |

Archives use fixed timestamps, ownership and sorted paths, so the same input
produces the same bytes. A SHA-256 sidecar is written next to the archive.

## Privacy

The redactor replaces:

- IPv4 and IPv6 addresses (loopback is preserved).
- `.local` names and the current host name.
- MAC addresses and UUIDs.
- URI credentials, passwords, tokens, API keys and SNMP communities.
- Serial numbers, email addresses, home paths and the current user name.
- Selected job-origin and printer-location fields.

**This is best-effort redaction, not a guarantee.** Printer names, document names,
custom configuration and unusual log formats can contain information the redactor
does not recognize. Always review the archive before attaching it to a public issue.

## Safety

- No `sudo`, no writes to CUPS and no print jobs.
- Commands have timeouts and output size limits.
- Missing tools and permission errors are recorded in `manifest.json`.
- The output path is never overwritten unless `--force` is used.

## Development

```sh
git clone https://github.com/htsecurity/cups-support-bundle.git
cd cups-support-bundle
uv sync
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

Tests use synthetic command output and verify that secrets are absent from the
resulting archive.

Made by [htsecurity](https://github.com/htsecurity). You'll find my other apps at [htsecurity.github.io](https://htsecurity.github.io/en/).

## License

MIT. See [LICENSE](LICENSE).

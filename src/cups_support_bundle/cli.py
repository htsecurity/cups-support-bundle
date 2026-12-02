from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from ._version import __version__
from .archive import write_bundle
from .collector import collect_bundle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cups-support-bundle",
        description=(
            "Collect read-only CUPS diagnostics into a sanitized .tar.gz archive. "
            "No root required, no print jobs and no configuration changes."
        ),
    )
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        help="output .tar.gz path (default: ./cups-support-TIMESTAMP.tar.gz)",
    )
    parser.add_argument(
        "--log-lines",
        type=int,
        default=400,
        metavar="N",
        help="number of log lines to include (default: 400)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace an existing output archive and checksum",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print a machine-readable summary",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 1 <= args.log_lines <= 10_000:
        parser.error("--log-lines must be between 1 and 10000")

    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    output = args.output or Path.cwd() / f"cups-support-{timestamp}.tar.gz"
    if output.suffixes[-2:] != [".tar", ".gz"]:
        output = output.with_name(output.name + ".tar.gz")

    try:
        bundle = collect_bundle(log_lines=args.log_lines)
        output, digest = write_bundle(output, bundle, force=args.force)
    except (OSError, FileExistsError) as error:
        print(f"cups-support-bundle: {error}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                {
                    "ok": True,
                    "archive": str(output),
                    "sha256": digest,
                    "files": len(bundle.files),
                    "commands": bundle.command_count,
                    "redactions": bundle.redactions,
                    "skipped": bundle.skipped,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"Created {output}")
        print(f"SHA-256: {digest}")
        print(
            f"{len(bundle.files)} files · {bundle.command_count} commands · "
            f"{bundle.redactions} redactions"
        )
        if bundle.skipped:
            print(f"Skipped {len(bundle.skipped)} unavailable files/commands.")
        print("Review the archive before sharing it publicly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cups_support_bundle.archive import read_archive, write_bundle
from cups_support_bundle.collector import BundleData, CommandResult, collect_bundle
from cups_support_bundle.redact import Redactor


def test_collector_redacts_command_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(args: list[str], *, timeout: float = 10.0) -> CommandResult:
        if args[:2] == ["lpstat", "-v"]:
            return CommandResult(
                "device for Office: ipp://admin:secret@192.168.1.50/ipp/print\n",
                "",
                0,
            )
        if args[:2] == ["lpstat", "-t"]:
            return CommandResult(
                "device for Office: ipp://admin:secret@192.168.1.50/ipp/print\n",
                "",
                0,
            )
        return CommandResult("", "", 0)

    monkeypatch.setattr("cups_support_bundle.collector.run_capture", fake_run)
    monkeypatch.setattr("cups_support_bundle.collector.read_tail", lambda *args: "")
    monkeypatch.setattr(Path, "read_text", lambda self, **kwargs: "")

    bundle = collect_bundle(
        log_lines=10,
        redactor=Redactor(hostname="alice-laptop", username="alice"),
    )

    combined = b"\n".join(bundle.files.values())
    assert b"192.168.1.50" not in combined
    assert b"admin:secret" not in combined
    assert b"secret@" not in combined
    assert b"192.0.2.1" in combined
    assert bundle.redactions > 0
    assert "manifest.json" in bundle.files
    assert "README.txt" in bundle.files

    manifest = json.loads(bundle.files["manifest.json"])
    assert manifest["redactions"] == bundle.redactions


def test_archive_contains_manifest_and_checksum(tmp_path: Path) -> None:
    bundle = BundleData(
        files={"README.txt": b"hello\n", "manifest.json": b"{}\n"},
        redactions=0,
        skipped=[],
        command_count=0,
    )
    output = tmp_path / "support.tar.gz"

    archive, digest = write_bundle(output, bundle)

    assert archive.exists()
    assert len(digest) == 64
    assert (tmp_path / "support.tar.gz.sha256").read_text().startswith(digest)
    assert read_archive(archive) == bundle.files

    with pytest.raises(FileExistsError):
        write_bundle(output, bundle)


def test_archive_is_reproducible(tmp_path: Path) -> None:
    bundle = BundleData(
        files={"b.txt": b"b", "a.txt": b"a"},
        redactions=0,
        skipped=[],
        command_count=0,
    )

    first, first_digest = write_bundle(tmp_path / "first.tar.gz", bundle)
    second, second_digest = write_bundle(tmp_path / "second.tar.gz", bundle)

    assert first.read_bytes() == second.read_bytes()
    assert first_digest == second_digest

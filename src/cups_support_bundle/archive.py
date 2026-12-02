from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

from .collector import BundleData


def write_bundle(
    output: Path,
    bundle: BundleData,
    *,
    force: bool = False,
) -> tuple[Path, str]:
    output = output.expanduser()
    checksum_path = output.with_name(output.name + ".sha256")
    if not force:
        for path in (output, checksum_path):
            if path.exists():
                raise FileExistsError(
                    f"{path} already exists. Use --force to replace it."
                )

    output.parent.mkdir(parents=True, exist_ok=True)
    archive_bytes = _build_archive(bundle)
    digest = hashlib.sha256(archive_bytes).hexdigest()

    output.write_bytes(archive_bytes)
    checksum_path.write_text(
        f"{digest}  {output.name}\n",
        encoding="utf-8",
    )
    return output, digest


def _build_archive(bundle: BundleData) -> bytes:
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(bundle.files):
            data = bundle.files[path]
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tar.addfile(info, io.BytesIO(data))

    compressed = io.BytesIO()
    with gzip.GzipFile(
        filename="",
        mode="wb",
        fileobj=compressed,
        compresslevel=9,
        mtime=0,
    ) as gzipped:
        gzipped.write(tar_buffer.getvalue())
    return compressed.getvalue()


def read_archive(path: Path) -> dict[str, bytes]:
    """Read a bundle into memory. Intended for verification and tests."""
    with tarfile.open(path, mode="r:gz") as tar:
        result: dict[str, bytes] = {}
        for member in tar.getmembers():
            if not member.isfile():
                continue
            extracted = tar.extractfile(member)
            if extracted is not None:
                result[member.name] = extracted.read()
        return result

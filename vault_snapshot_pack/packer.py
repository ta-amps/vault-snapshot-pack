"""AES-256 encrypted ZIP packing, read-back verification, restore, and audit."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import time
from pathlib import Path
from typing import Callable, Mapping, Sequence

import pyzipper

from .planner import DEFAULT_CHUNK_BYTES, DEFAULT_CHUNK_FILES, DEFAULT_DEDUP_THRESHOLD
from .snapshot import DEFAULT_SQLITE_PAGES, source_stream

DEFAULT_DISK_RESERVE_BYTES = 3_500_000_000
DEFAULT_RESTORE_HEADROOM_BYTES = 1_000_000_000
STREAM_CHUNK_BYTES = 2 * 1024 * 1024

PRECOMPRESSED_SUFFIXES = frozenset(
    {
        ".mp3",
        ".mp4",
        ".m4a",
        ".m4v",
        ".mov",
        ".webm",
        ".mkv",
        ".flac",
        ".zip",
        ".gz",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".pack",
        ".dmg",
    }
)


class DiskSpaceError(RuntimeError):
    """Raised when free disk space is below the configured safety floor."""


class FileMutatedError(RuntimeError):
    """Raised when a source file shrinks or changes mtime_ns while being streamed."""


class IntegrityError(ValueError):
    """Raised when archive format, encryption flags, or SHA-256 digests fail verification."""


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest of a file using streaming file_digest."""
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _validate_rel_path(source_root: Path, rel: str) -> Path:
    rel_path = Path(rel)
    if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
        raise ValueError(f"Unsafe relative path: {rel!r}")
    root = source_root.resolve()
    full = root / rel_path
    if full.is_symlink():
        raise ValueError(f"Symlink refused: {rel!r}")
    resolved = full.resolve()
    if not resolved.is_relative_to(root) or resolved != full:
        raise ValueError(f"Path escapes root or traverses symlink: {rel!r}")
    return full


def _check_disk_floor(
    target_dir: Path,
    min_free_bytes: int,
    disk_usage_fn: Callable[[Path], object] = shutil.disk_usage,
) -> None:
    usage = disk_usage_fn(target_dir)
    free = int(getattr(usage, "free"))
    if free < min_free_bytes:
        raise DiskSpaceError(
            f"Free space {free} bytes is below safety reserve {min_free_bytes} bytes."
        )


def pack_archive(
    label: str,
    source_root: Path,
    rel_paths: Sequence[str],
    output_dir: Path,
    *,
    passphrase: bytes | None = None,
    compress_level: int = 4,
    min_free_bytes: int = DEFAULT_DISK_RESERVE_BYTES,
    redact_rules: Mapping[str, Sequence[str]] | None = None,
    sqlite_pages: int = DEFAULT_SQLITE_PAGES,
    allow_mutating_prefixes: Sequence[str] = (),
    temp_root: Path | None = None,
    disk_usage_fn: Callable[[Path], object] = shutil.disk_usage,
    on_before_member_finish: Callable[[str, Path], None] | None = None,
) -> dict:
    """Pack `rel_paths` into an optionally AES-256 encrypted ZIP and read-back verify every byte.

    If both the final archive and receipt JSON already exist, returns the verified receipt without
    re-packing (idempotent resume).
    """
    if not rel_paths:
        raise ValueError("Cannot build an empty archive.")
    if not label or "/" in label or "\\" in label or ".." in label:
        raise ValueError(f"Invalid archive label: {label!r}")

    out_dir = Path(output_dir).resolve()
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    protected = passphrase is not None
    if protected and len(passphrase) == 0:
        raise ValueError("Passphrase must be non-empty when encryption is enabled.")

    archive_path = out_dir / (f"{label}.enc.zip" if protected else f"{label}.zip")
    receipt_path = out_dir / f"{label}.receipt.json"
    entries_path = out_dir / f"{label}.entries.json"

    if archive_path.exists() and receipt_path.exists() and entries_path.exists():
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        if (
            archive_path.stat().st_size == receipt.get("size")
            and sha256_file(archive_path) == receipt.get("sha256")
        ):
            return receipt

    _check_disk_floor(out_dir, min_free_bytes, disk_usage_fn=disk_usage_fn)

    part_path = archive_path.with_suffix(".part")
    if part_path.exists():
        part_path.unlink()

    started = time.monotonic()
    entries: list[list] = []
    seen_rel: set[str] = set()
    root = Path(source_root).resolve()

    try:
        with pyzipper.AESZipFile(
            part_path,
            "w",
            compression=pyzipper.ZIP_DEFLATED,
            compresslevel=compress_level,
            allowZip64=True,
        ) as zipf:
            if protected:
                zipf.setpassword(passphrase)
                zipf.setencryption(pyzipper.WZ_AES, nbits=256)

            for rel in rel_paths:
                if rel in seen_rel:
                    raise ValueError(f"Duplicate path in batch: {rel!r}")
                seen_rel.add(rel)
                src_path = _validate_rel_path(root, rel)

                with source_stream(
                    src_path,
                    rel,
                    temp_root=temp_root or out_dir / ".tmp",
                    redact_rules=redact_rules,
                    pages=sqlite_pages,
                ) as (stream, is_snapshot):
                    st_before = os.fstat(stream.fileno())
                    if not stat.S_ISREG(st_before.st_mode):
                        raise RuntimeError(f"Non-regular file refused: {rel}")

                    info = zipf.zipinfo_cls.from_file(src_path, rel, strict_timestamps=False)
                    info.file_size = st_before.st_size
                    info.compress_type = (
                        pyzipper.ZIP_STORED
                        if src_path.suffix.lower() in PRECOMPRESSED_SUFFIXES
                        else pyzipper.ZIP_DEFLATED
                    )
                    info._compresslevel = compress_level

                    hasher = hashlib.sha256()
                    remaining = st_before.st_size
                    with zipf.open(info, "w", force_zip64=st_before.st_size > (2**31 - 1)) as out:
                        while remaining > 0:
                            chunk = stream.read(min(STREAM_CHUNK_BYTES, remaining))
                            if not chunk:
                                raise FileMutatedError(f"File truncated while reading: {rel}")
                            hasher.update(chunk)
                            out.write(chunk)
                            remaining -= len(chunk)

                    if on_before_member_finish is not None:
                        on_before_member_finish(rel, src_path)

                    st_after = os.fstat(stream.fileno())
                    mutable_ok = any(rel.startswith(pfx) for pfx in allow_mutating_prefixes)
                    if (
                        not is_snapshot
                        and not mutable_ok
                        and (
                            st_before.st_mtime_ns != st_after.st_mtime_ns
                            or st_before.st_size != st_after.st_size
                        )
                    ):
                        raise FileMutatedError(f"Source file mutated during backup: {rel}")

                    entries.append([rel, st_before.st_size, hasher.hexdigest(), is_snapshot])

        # Full read-back verification before atomic promotion.
        verify_archive_readback(part_path, entries, passphrase=passphrase)

        outer_sha256 = sha256_file(part_path)
        archive_size = part_path.stat().st_size
        result = {
            "schema": "vault-snapshot-pack.receipt/1",
            "label": label,
            "file_name": archive_path.name,
            "sha256": outer_sha256,
            "size": archive_size,
            "source_bytes": sum(int(row[1]) for row in entries),
            "count": len(entries),
            "protected": protected,
            "encryption": "WZ_AES-256" if protected else "none",
            "seconds": round(time.monotonic() - started, 4),
        }
        os.replace(part_path, archive_path)
        entries_tmp = entries_path.with_suffix(".tmp")
        entries_tmp.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
        os.replace(entries_tmp, entries_path)
        receipt_tmp = receipt_path.with_suffix(".tmp")
        receipt_tmp.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        os.replace(receipt_tmp, receipt_path)
        return result
    except Exception:
        if part_path.exists():
            part_path.unlink(missing_ok=True)
        raise


def verify_archive_readback(
    archive_path: Path,
    entries: Sequence[Sequence],
    *,
    passphrase: bytes | None = None,
) -> None:
    """Reopen `archive_path` and verify member count, encryption flags, and per-member SHA-256."""
    protected = passphrase is not None
    with pyzipper.AESZipFile(archive_path, "r") as reader:
        if protected:
            reader.setpassword(passphrase)
        infos = reader.infolist()
        if len(infos) != len(entries):
            raise IntegrityError(
                f"Member count mismatch: expected {len(entries)}, found {len(infos)}."
            )
        if protected and not all(info.flag_bits & 1 for info in infos):
            raise IntegrityError("Unencrypted member found inside protected archive.")
        for row in entries:
            rel, expected_size, expected_digest = row[0], int(row[1]), str(row[2])
            hasher = hashlib.sha256()
            total = 0
            with reader.open(rel, "r") as member:
                while chunk := member.read(STREAM_CHUNK_BYTES):
                    hasher.update(chunk)
                    total += len(chunk)
            if total != expected_size or hasher.hexdigest() != expected_digest:
                raise IntegrityError(f"Read-back digest mismatch for {rel!r}.")


def restore_archive(
    archive_path: Path,
    receipt_path: Path,
    destination_dir: Path,
    *,
    passphrase: bytes | None = None,
    entries_path: Path | None = None,
    min_free_headroom: int = DEFAULT_RESTORE_HEADROOM_BYTES,
    disk_usage_fn: Callable[[Path], object] = shutil.disk_usage,
) -> Path:
    """Verify outer archive SHA-256 against receipt, extract safely, and check every file hash."""
    arc = Path(archive_path).resolve()
    rec_p = Path(receipt_path).resolve()
    ent_p = (
        Path(entries_path).resolve()
        if entries_path is not None
        else rec_p.with_name(rec_p.name.replace(".receipt.json", ".entries.json"))
    )
    if not arc.is_file():
        raise ValueError(f"Archive not found: {arc}")
    receipt = json.loads(rec_p.read_text(encoding="utf-8"))
    entries = json.loads(ent_p.read_text(encoding="utf-8"))

    if arc.stat().st_size != int(receipt["size"]) or sha256_file(arc) != receipt["sha256"]:
        raise IntegrityError("Archive outer size or SHA-256 does not match receipt.")

    dest_parent = Path(destination_dir).resolve()
    dest_parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _check_disk_floor(
        dest_parent,
        int(receipt["source_bytes"]) + min_free_headroom,
        disk_usage_fn=disk_usage_fn,
    )

    expected = {row[0]: (int(row[1]), str(row[2])) for row in entries}
    extract_root = Path(tempfile.mkdtemp(dir=dest_parent, prefix="restored-"))
    with pyzipper.AESZipFile(arc, "r") as reader:
        if receipt.get("protected"):
            if not passphrase:
                raise ValueError("Passphrase required to restore encrypted archive.")
            reader.setpassword(passphrase)
        for info in reader.infolist():
            name = info.filename
            rel_p = Path(name)
            if name not in expected or rel_p.is_absolute() or ".." in rel_p.parts:
                raise IntegrityError(f"Unexpected or unsafe member path in archive: {name!r}")
            out_path = (extract_root / rel_p).resolve()
            if not out_path.is_relative_to(extract_root):
                raise IntegrityError(f"Zip-slip escape blocked: {name!r}")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with reader.open(info, "r") as src, out_path.open("xb") as dst:
                shutil.copyfileobj(src, dst, length=1024 * 1024)
            if (out_path.stat().st_size, sha256_file(out_path)) != expected[name]:
                raise IntegrityError(f"Extracted file failed verification: {name!r}")
    return extract_root


def audit_plan(
    source_root: Path,
    plan: Mapping,
    output_dir: Path,
) -> dict:
    """Audit plan partition integrity, source immutability, and packed archive outer SHA-256."""
    root = Path(source_root).resolve()
    out_dir = Path(output_dir).resolve()
    files = plan["files"]
    copies = plan["copies"]
    packed = plan["packed"]
    batches = plan["batches"]

    issues: list[list[str]] = []
    for dup, target in copies.items():
        if target in copies or files[dup][0] != files[target][0] or files[dup][2] != files[target][2]:
            issues.append(["dedup_mismatch", dup])

    seen = set(packed) | set(copies)
    checked_sources = 0
    for batch in batches:
        for rel in batch["files"]:
            if rel in seen or rel not in files:
                issues.append(["partition_error", rel])
                continue
            seen.add(rel)
            fpath = root / rel
            if not fpath.is_file() or fpath.is_symlink() or fpath.resolve() != fpath:
                issues.append(["missing_or_symlink", rel])
                continue
            st = fpath.stat()
            if st.st_size != int(files[rel][0]) or st.st_mtime_ns != int(files[rel][1]):
                issues.append(["source_changed", rel])
            checked_sources += 1

    if seen != set(files):
        issues.append(["coverage_incomplete", str(len(set(files) - seen))])

    verified_archives = 0
    for batch in batches:
        receipt_p = out_dir / f"{batch['label']}.receipt.json"
        if receipt_p.is_file():
            rec = json.loads(receipt_p.read_text(encoding="utf-8"))
            arc_p = out_dir / rec["file_name"]
            if not arc_p.is_file() or sha256_file(arc_p) != rec["sha256"]:
                issues.append(["archive_corrupt", batch["label"]])
            else:
                verified_archives += 1

    return {
        "checked_sources": checked_sources,
        "total_paths": len(files),
        "verified_archives": verified_archives,
        "issues": issues,
        "ok": len(issues) == 0,
    }

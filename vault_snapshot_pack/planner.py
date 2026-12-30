"""Deterministic tree scanning, SHA-256 deduplication, and bounded chunk planning."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from .snapshot import open_nofollow

DEFAULT_DEDUP_THRESHOLD = 200_000
DEFAULT_CHUNK_BYTES = 190_000_000
DEFAULT_CHUNK_FILES = 2_000


def _digest_nofollow(path: Path) -> tuple[int, int, str]:
    with open_nofollow(path) as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {path}")
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
        return st.st_size, st.st_mtime_ns, digest


def scan_tree(
    source_root: Path,
    *,
    omit_globs: Sequence[str] = (),
) -> dict[str, list]:
    """Walk `source_root` without following symlinks and record `[size, mtime_ns, sha256]`."""
    root = Path(source_root).resolve()
    if not root.is_dir():
        raise ValueError(f"Source root is not a directory: {source_root}")

    records: dict[str, list] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        kept_dirs: list[str] = []
        for dname in dirnames:
            dpath = Path(dirpath) / dname
            if dpath.is_symlink():
                continue
            rel_dir = dpath.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel_dir, g) or fnmatch.fnmatch(dname, g) for g in omit_globs):
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(fname, g) for g in omit_globs):
                continue
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            size, mtime_ns, digest = _digest_nofollow(fpath)
            records[rel] = [size, mtime_ns, digest]
    return records


def build_plan(
    file_records: Mapping[str, Sequence],
    *,
    dedup_threshold: int = DEFAULT_DEDUP_THRESHOLD,
    max_chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    max_chunk_files: int = DEFAULT_CHUNK_FILES,
    already_packed: Mapping[str, str] | None = None,
    group_prefix: str = "pack",
) -> dict:
    """Partition scanned files into deduplicated pointers and size/count-bounded ZIP batches.

    Invariants enforced before returning:
    - Every input path appears in exactly one bucket (`packed`, `copies`, or `batches`).
    - Duplicate map has zero chains (`set(copies) & set(copies.values()) == set()`).
    - Every batch respects `max_chunk_files` and `max_chunk_bytes` (except a single file larger
      than `max_chunk_bytes`, which occupies its own single-file batch).
    """
    if dedup_threshold < 0 or max_chunk_bytes <= 0 or max_chunk_files <= 0:
        raise ValueError("Invalid planner thresholds.")

    packed = dict(already_packed or {})
    seen_hashes: dict[str, str] = {}
    for rel in sorted(packed):
        if rel not in file_records:
            raise ValueError(f"already_packed path missing from inventory: {rel}")
        size, _, digest = file_records[rel]
        if size >= dedup_threshold:
            seen_hashes.setdefault(digest, rel)

    copies: dict[str, str] = {}
    queued: list[str] = []
    for rel in sorted(file_records):
        if rel in packed:
            continue
        size, _, digest = file_records[rel]
        if size >= dedup_threshold and digest in seen_hashes:
            copies[rel] = seen_hashes[digest]
            continue
        if size >= dedup_threshold:
            seen_hashes[digest] = rel
        queued.append(rel)

    batches: list[dict] = []
    chunk: list[str] = []
    chunk_bytes = 0
    index = 1

    def flush() -> None:
        nonlocal chunk, chunk_bytes, index
        if chunk:
            batches.append(
                {
                    "label": f"{group_prefix}-{index:03d}",
                    "files": chunk[:],
                    "source_bytes": chunk_bytes,
                }
            )
            chunk = []
            chunk_bytes = 0
            index += 1

    for rel in queued:
        size = int(file_records[rel][0])
        if chunk and (chunk_bytes + size > max_chunk_bytes or len(chunk) >= max_chunk_files):
            flush()
        chunk.append(rel)
        chunk_bytes += size
    flush()

    # Enforce strict partition and non-chaining invariants.
    covered: list[str] = list(packed) + list(copies) + [f for b in batches for f in b["files"]]
    if len(covered) != len(set(covered)) or set(covered) != set(file_records):
        raise AssertionError("Plan partition invariant violated.")
    if set(copies) & set(copies.values()):
        raise AssertionError("Chained duplicate invariant violated.")

    dedup_saved_bytes = sum(int(file_records[rel][0]) for rel in copies)
    return {
        "schema": "vault-snapshot-pack.plan/1",
        "thresholds": {
            "dedup_threshold_bytes": dedup_threshold,
            "max_chunk_bytes": max_chunk_bytes,
            "max_chunk_files": max_chunk_files,
        },
        "files": {k: [int(v[0]), int(v[1]), str(v[2])] for k, v in sorted(file_records.items())},
        "packed": packed,
        "copies": copies,
        "batches": batches,
        "stats": {
            "total_files": len(file_records),
            "unique_queued_files": len(queued),
            "duplicate_files": len(copies),
            "dedup_saved_bytes": dedup_saved_bytes,
            "batch_count": len(batches),
        },
    }

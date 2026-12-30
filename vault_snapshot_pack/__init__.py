"""Offline-verified AES-256 ZIP snapshot packer with live SQLite backup support."""

from .packer import (
    DEFAULT_CHUNK_BYTES,
    DEFAULT_CHUNK_FILES,
    DEFAULT_DEDUP_THRESHOLD,
    DEFAULT_DISK_RESERVE_BYTES,
    DiskSpaceError,
    FileMutatedError,
    IntegrityError,
    audit_plan,
    pack_archive,
    restore_archive,
    sha256_file,
)
from .planner import build_plan, scan_tree
from .snapshot import (
    DEFAULT_SQLITE_PAGES,
    is_sqlite_file,
    load_redact_rules,
    open_nofollow,
    source_stream,
)

__all__ = [
    "DEFAULT_CHUNK_BYTES",
    "DEFAULT_CHUNK_FILES",
    "DEFAULT_DEDUP_THRESHOLD",
    "DEFAULT_DISK_RESERVE_BYTES",
    "DEFAULT_SQLITE_PAGES",
    "DiskSpaceError",
    "FileMutatedError",
    "IntegrityError",
    "audit_plan",
    "build_plan",
    "is_sqlite_file",
    "load_redact_rules",
    "open_nofollow",
    "pack_archive",
    "restore_archive",
    "scan_tree",
    "sha256_file",
    "source_stream",
]

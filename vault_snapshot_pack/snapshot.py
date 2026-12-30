"""Safe file opening (O_NOFOLLOW) and consistent live SQLite snapshotting."""

from __future__ import annotations

import contextlib
import fnmatch
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import BinaryIO, Iterator, Mapping, Sequence

SQLITE_HEADER = b"SQLite format 3\x00"
SQLITE_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3"})
DEFAULT_SQLITE_PAGES = 4096
DEFAULT_SQLITE_SLEEP = 0.2
_SAFE_IDENT = re.compile(r"^[A-Za-z0-9_.-]+$")


def open_nofollow(path: Path) -> BinaryIO:
    """Open a file read-only while refusing symlinks at the final path component."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    def _opener(file_path: str, flags: int) -> int:
        return os.open(file_path, flags | nofollow)

    return open(path, "rb", opener=_opener)


def is_sqlite_file(path: Path) -> bool:
    """Return True when path has a SQLite suffix and the 16-byte SQLite3 magic header."""
    if path.suffix.lower() not in SQLITE_SUFFIXES:
        return False
    with open_nofollow(path) as handle:
        return handle.read(16) == SQLITE_HEADER


def load_redact_rules(config_path: Path | None) -> dict[str, list[str]]:
    """Load user-supplied table redaction rules from JSON.

    Expected JSON structure:
    {"tables_by_pattern": {"*.db": ["session_tokens", "cache_kv"]}}
    or a flat mapping {"app_state.db": ["session_tokens"]}.
    """
    if config_path is None:
        return {}
    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Redaction config must be a JSON object.")
    mapping = raw.get("tables_by_pattern", raw)
    if not isinstance(mapping, dict):
        raise ValueError("tables_by_pattern must be a JSON object.")
    rules: dict[str, list[str]] = {}
    for pattern, tables in mapping.items():
        if not isinstance(pattern, str) or not isinstance(tables, list):
            raise ValueError(f"Invalid redaction rule for pattern {pattern!r}.")
        cleaned: list[str] = []
        for table in tables:
            if not isinstance(table, str) or not _SAFE_IDENT.fullmatch(table):
                raise ValueError(f"Unsafe table identifier in redaction config: {table!r}")
            cleaned.append(table)
        rules[pattern] = cleaned
    return rules


def _matching_tables(
    rel_posix: str,
    file_name: str,
    redact_rules: Mapping[str, Sequence[str]] | None,
) -> list[str]:
    if not redact_rules:
        return []
    tables: list[str] = []
    seen: set[str] = set()
    for pattern, names in redact_rules.items():
        if fnmatch.fnmatch(file_name, pattern) or fnmatch.fnmatch(rel_posix, pattern):
            for name in names:
                if not _SAFE_IDENT.fullmatch(name):
                    raise ValueError(f"Unsafe table identifier: {name!r}")
                if name not in seen:
                    seen.add(name)
                    tables.append(name)
    return tables


@contextlib.contextmanager
def source_stream(
    path: Path,
    rel_posix: str,
    *,
    temp_root: Path | None = None,
    redact_rules: Mapping[str, Sequence[str]] | None = None,
    pages: int = DEFAULT_SQLITE_PAGES,
    sleep: float = DEFAULT_SQLITE_SLEEP,
) -> Iterator[tuple[BinaryIO, bool]]:
    """Yield `(binary_stream, is_snapshot)` for regular files or live SQLite databases.

    For SQLite files, takes a consistent read-only online backup via `sqlite3.Connection.backup`,
    optionally deletes and VACUUMs user-configured tables in the temporary copy, and enforces
    `PRAGMA quick_check == ('ok',)` before streaming.
    """
    if not is_sqlite_file(path):
        with open_nofollow(path) as handle:
            yield handle, False
        return

    if temp_root is not None:
        temp_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=temp_root, prefix="vsp-sql-") as tmp_dir:
        snap = Path(tmp_dir) / "snapshot.sqlite"
        ro_uri = path.resolve().as_uri() + "?mode=ro"
        with (
            contextlib.closing(sqlite3.connect(ro_uri, uri=True)) as src_db,
            contextlib.closing(sqlite3.connect(snap)) as dst_db,
        ):
            src_db.backup(dst_db, pages=pages, sleep=sleep)
            tables = _matching_tables(rel_posix, path.name, redact_rules)
            if tables:
                changed = False
                for table in tables:
                    exists = dst_db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                        (table,),
                    ).fetchone()
                    if exists:
                        quoted = '"' + table.replace('"', '""') + '"'
                        dst_db.execute(f"DELETE FROM {quoted}")
                        changed = True
                if changed:
                    dst_db.commit()
                    dst_db.execute("VACUUM")
            check = dst_db.execute("PRAGMA quick_check").fetchone()
            if check != ("ok",):
                raise ValueError(f"SQLite snapshot failed PRAGMA quick_check: {check!r}")
        with snap.open("rb") as handle:
            yield handle, True

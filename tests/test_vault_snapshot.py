"""Offline synthetic verification suite for vault-snapshot-pack."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

import pyzipper

from vault_snapshot_pack import (
    DEFAULT_CHUNK_BYTES,
    DEFAULT_CHUNK_FILES,
    DEFAULT_DEDUP_THRESHOLD,
    DEFAULT_DISK_RESERVE_BYTES,
    DiskSpaceError,
    FileMutatedError,
    IntegrityError,
    audit_plan,
    build_plan,
    is_sqlite_file,
    load_redact_rules,
    open_nofollow,
    pack_archive,
    restore_archive,
    scan_tree,
    sha256_file,
)
from vault_snapshot_pack.cli import main as cli_main

TEST_KEY = b"synthetic-vault-test-key-2026"
WRONG_KEY = b"wrong-vault-test-key-2026"


def _make_wal_db(db_path: Path) -> sqlite3.Connection:
    """Create a WAL-mode SQLite database and leave an active uncheckpointed writer open."""
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("CREATE TABLE session_tokens (id INTEGER PRIMARY KEY, blob TEXT)")
    conn.execute("CREATE TABLE ephemeral_kv (k TEXT PRIMARY KEY, v TEXT)")
    conn.executemany(
        "INSERT INTO notes (body) VALUES (?)",
        [(f"retained-entry-{i}",) for i in range(40)],
    )
    conn.executemany(
        "INSERT INTO session_tokens (blob) VALUES (?)",
        [(f"REDACTED_TOKEN_MARKER_{i}",) for i in range(10)],
    )
    conn.execute("INSERT INTO ephemeral_kv VALUES ('tmp_key', 'REDACTED_KV_MARKER')")
    conn.commit()
    # Start a new write that lives in the WAL file while keeping the connection open.
    conn.execute("INSERT INTO notes (body) VALUES ('wal-live-entry-41')")
    conn.commit()
    return conn


class VaultSnapshotPackTests(unittest.TestCase):
    def test_01_live_wal_sqlite_snapshot_redaction_and_quick_check(self) -> None:
        """Live WAL SQLite db.backup(pages=4096) + PRAGMA quick_check + user table redaction."""
        with tempfile.TemporaryDirectory(prefix="vsp-test-") as td:
            root = Path(td)
            src = root / "src"
            out = root / "out"
            dst = root / "dst"
            src.mkdir()

            db_path = src / "app_state.db"
            writer = _make_wal_db(db_path)
            try:
                self.assertTrue(is_sqlite_file(db_path))
                cfg_path = root / "redact.json"
                cfg_path.write_text(
                    json.dumps(
                        {"tables_by_pattern": {"*.db": ["session_tokens", "ephemeral_kv"]}}
                    ),
                    encoding="utf-8",
                )
                rules = load_redact_rules(cfg_path)

                receipt = pack_archive(
                    "db-snap",
                    src,
                    ["app_state.db"],
                    out,
                    passphrase=TEST_KEY,
                    min_free_bytes=1,
                    redact_rules=rules,
                )
                self.assertEqual(receipt["count"], 1)
                self.assertEqual(receipt["encryption"], "WZ_AES-256")

                restored = restore_archive(
                    out / receipt["file_name"],
                    out / "db-snap.receipt.json",
                    dst,
                    passphrase=TEST_KEY,
                    min_free_headroom=1,
                )
                restored_db = restored / "app_state.db"
                raw_bytes = restored_db.read_bytes()
                self.assertNotIn(b"REDACTED_TOKEN_MARKER_", raw_bytes)
                self.assertNotIn(b"REDACTED_KV_MARKER", raw_bytes)

                with contextlib.closing(sqlite3.connect(restored_db)) as check_db:
                    self.assertEqual(check_db.execute("PRAGMA quick_check").fetchone(), ("ok",))
                    notes_count = check_db.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
                    tok_count = check_db.execute("SELECT COUNT(*) FROM session_tokens").fetchone()[0]
                    kv_count = check_db.execute("SELECT COUNT(*) FROM ephemeral_kv").fetchone()[0]
                    has_wal_row = check_db.execute(
                        "SELECT 1 FROM notes WHERE body='wal-live-entry-41'"
                    ).fetchone()
                self.assertEqual(notes_count, 41)
                self.assertIsNotNone(has_wal_row)
                self.assertEqual(tok_count, 0)
                self.assertEqual(kv_count, 0)

                # Original live database remains completely untouched.
                orig_tok = writer.execute("SELECT COUNT(*) FROM session_tokens").fetchone()[0]
                self.assertEqual(orig_tok, 10)
            finally:
                writer.close()

    def test_02_nofollow_symlink_and_path_traversal_refusal(self) -> None:
        """O_NOFOLLOW rejects symlinks directly and packer rejects symlink/traversal paths."""
        with tempfile.TemporaryDirectory(prefix="vsp-test-") as td:
            root = Path(td)
            src = root / "src"
            out = root / "out"
            src.mkdir()
            outside = root / "outside.txt"
            outside.write_text("outside-content\n", encoding="utf-8")
            link = src / "escape.txt"
            link.symlink_to(outside)

            with self.assertRaises(OSError):
                with open_nofollow(link):
                    pass

            with self.assertRaises(ValueError):
                pack_archive("bad-link", src, ["escape.txt"], out, min_free_bytes=1)

            with self.assertRaises(ValueError):
                pack_archive("bad-dotdot", src, ["../outside.txt"], out, min_free_bytes=1)

            # scan_tree must skip symlinks cleanly.
            (src / "good.txt").write_text("ok\n", encoding="utf-8")
            scanned = scan_tree(src)
            self.assertEqual(list(scanned.keys()), ["good.txt"])

    def test_03_mid_read_mutation_caught_without_promoting_archive(self) -> None:
        """Detect source mtime_ns/size mutation during streaming and clean up .part file."""
        with tempfile.TemporaryDirectory(prefix="vsp-test-") as td:
            root = Path(td)
            src = root / "src"
            out = root / "out"
            src.mkdir()
            target = src / "active.bin"
            target.write_bytes(b"A" * 65536)

            def mutate_during_pack(rel: str, path: Path) -> None:
                st = path.stat()
                path.write_bytes(b"B" * 65536)
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))

            with self.assertRaises(FileMutatedError):
                pack_archive(
                    "mutated",
                    src,
                    ["active.bin"],
                    out,
                    passphrase=TEST_KEY,
                    min_free_bytes=1,
                    on_before_member_finish=mutate_during_pack,
                )

            self.assertFalse((out / "mutated.enc.zip").exists())
            self.assertFalse((out / "mutated.enc.part").exists())
            self.assertFalse((out / "mutated.receipt.json").exists())

    def test_04_dedup_200kb_threshold_and_chunk_boundaries(self) -> None:
        """Verify >=200 KB SHA-256 deduplication and 190 MB / 2,000-file chunk splits."""
        with tempfile.TemporaryDirectory(prefix="vsp-test-") as td:
            src = Path(td) / "src"
            src.mkdir()
            big_payload = hashlib.sha256(b"seed").digest() * 7000  # 224,000 bytes (>= 200 KB)
            small_payload = b"S" * 100_000  # 100,000 bytes (< 200 KB)

            (src / "big_a.bin").write_bytes(big_payload)
            (src / "big_b.bin").write_bytes(big_payload)
            (src / "big_c.bin").write_bytes(big_payload)
            (src / "small_a.bin").write_bytes(small_payload)
            (src / "small_b.bin").write_bytes(small_payload)

            scanned = scan_tree(src)
            plan = build_plan(scanned, dedup_threshold=DEFAULT_DEDUP_THRESHOLD)
            self.assertEqual(plan["stats"]["total_files"], 5)
            self.assertEqual(plan["stats"]["duplicate_files"], 2)
            self.assertEqual(plan["stats"]["dedup_saved_bytes"], 2 * len(big_payload))
            self.assertEqual(plan["copies"], {"big_b.bin": "big_a.bin", "big_c.bin": "big_a.bin"})
            # Small duplicates (< 200 KB) stay independent rather than deduplicated.
            self.assertNotIn("small_b.bin", plan["copies"])

        # Synthetic 2,001-file count split and 190 MB byte split checks.
        many_records = {f"f-{i:04d}.txt": [1024, 1, f"{i:064x}"] for i in range(2001)}
        count_plan = build_plan(
            many_records,
            dedup_threshold=DEFAULT_DEDUP_THRESHOLD,
            max_chunk_bytes=DEFAULT_CHUNK_BYTES,
            max_chunk_files=DEFAULT_CHUNK_FILES,
        )
        self.assertEqual(count_plan["stats"]["batch_count"], 2)
        self.assertEqual(len(count_plan["batches"][0]["files"]), 2000)
        self.assertEqual(len(count_plan["batches"][1]["files"]), 1)

        heavy_records = {
            "h1.bin": [100_000_000, 1, "1" * 64],
            "h2.bin": [100_000_000, 1, "2" * 64],
        }
        byte_plan = build_plan(heavy_records, max_chunk_bytes=DEFAULT_CHUNK_BYTES)
        self.assertEqual(byte_plan["stats"]["batch_count"], 2)

    def test_05_aes256_readback_verification_tamper_wrong_key_and_idempotency(self) -> None:
        """Verify WZ_AES-256 flags, wrong-key failure, tamper detection, restore, and idempotent resume."""
        with tempfile.TemporaryDirectory(prefix="vsp-test-") as td:
            root = Path(td)
            src = root / "src"
            out = root / "out"
            dst = root / "dst"
            src.mkdir()

            doc = src / "notes.md"
            doc.write_text("vault snapshot integrity fixture\n" * 50, encoding="utf-8")
            media = src / "clip.mp4"
            media.write_bytes(os.urandom(250_000))

            receipt_1 = pack_archive(
                "batch-001",
                src,
                ["notes.md", "clip.mp4"],
                out,
                passphrase=TEST_KEY,
                min_free_bytes=1,
            )
            arc = out / receipt_1["file_name"]
            rec_file = out / "batch-001.receipt.json"

            # Verify compression policy (DEFLATED for text, STORED for precompressed mp4) and WZ_AES flag.
            with pyzipper.AESZipFile(arc, "r") as reader:
                reader.setpassword(TEST_KEY)
                by_name = {info.filename: info for info in reader.infolist()}
                self.assertEqual(by_name["notes.md"].compress_type, pyzipper.ZIP_DEFLATED)
                self.assertEqual(by_name["clip.mp4"].compress_type, pyzipper.ZIP_STORED)
                self.assertTrue(all(info.flag_bits & 1 for info in by_name.values()))

            # Idempotent re-run returns exact same receipt without rewriting archive.
            mtime_before = arc.stat().st_mtime_ns
            receipt_2 = pack_archive(
                "batch-001",
                src,
                ["notes.md", "clip.mp4"],
                out,
                passphrase=TEST_KEY,
                min_free_bytes=1,
            )
            self.assertEqual(receipt_1["sha256"], receipt_2["sha256"])
            self.assertEqual(arc.stat().st_mtime_ns, mtime_before)

            # Wrong passphrase fails decryption.
            with self.assertRaises(RuntimeError):
                restore_archive(arc, rec_file, dst, passphrase=WRONG_KEY, min_free_headroom=1)

            # Valid restore reproduces byte-identical files.
            restored = restore_archive(arc, rec_file, dst, passphrase=TEST_KEY, min_free_headroom=1)
            self.assertEqual(sha256_file(restored / "notes.md"), sha256_file(doc))
            self.assertEqual(sha256_file(restored / "clip.mp4"), sha256_file(media))

            # Tampering a single byte in the encrypted archive is caught by outer SHA-256 check.
            tampered = out / "tampered.enc.zip"
            buf = bytearray(arc.read_bytes())
            buf[len(buf) // 2] ^= 0xFF
            tampered.write_bytes(bytes(buf))
            with self.assertRaises(IntegrityError):
                restore_archive(tampered, rec_file, dst, passphrase=TEST_KEY, min_free_headroom=1)

    def test_06_disk_reserve_guard_3_5_gb_floor(self) -> None:
        """Abort cleanly with DiskSpaceError before writing .part when free space < 3.5 GB."""
        with tempfile.TemporaryDirectory(prefix="vsp-test-") as td:
            root = Path(td)
            src = root / "src"
            out = root / "out"
            src.mkdir()
            (src / "sample.txt").write_text("reserve guard test\n", encoding="utf-8")

            low_disk = lambda _p: SimpleNamespace(total=10_000_000_000, used=7_000_000_000, free=3_000_000_000)
            with self.assertRaises(DiskSpaceError):
                pack_archive(
                    "low-space",
                    src,
                    ["sample.txt"],
                    out,
                    passphrase=TEST_KEY,
                    min_free_bytes=DEFAULT_DISK_RESERVE_BYTES,
                    disk_usage_fn=low_disk,
                )
            self.assertFalse((out / "low-space.enc.part").exists())
            self.assertFalse((out / "low-space.enc.zip").exists())

    def test_07_end_to_end_cli_plan_pack_audit_restore(self) -> None:
        """Exercise full CLI flow with user redaction config and audit verification."""
        with tempfile.TemporaryDirectory(prefix="vsp-cli-") as td:
            root = Path(td)
            src = root / "src"
            out = root / "out"
            dst = root / "dst"
            src.mkdir()
            (src / "doc.txt").write_text("cli smoke fixture\n", encoding="utf-8")
            dup = b"D" * 210_000
            (src / "dup1.bin").write_bytes(dup)
            (src / "dup2.bin").write_bytes(dup)

            key_file = root / "passphrase.txt"
            key_file.write_bytes(TEST_KEY + b"\n")
            plan_file = root / "plan.json"

            self.assertEqual(cli_main(["plan", str(src), "--out", str(plan_file)]), 0)
            self.assertEqual(
                cli_main(
                    [
                        "pack",
                        str(src),
                        "--plan",
                        str(plan_file),
                        "--out-dir",
                        str(out),
                        "--passphrase-file",
                        str(key_file),
                        "--min-free-bytes",
                        "1",
                    ]
                ),
                0,
            )
            self.assertEqual(
                cli_main(["audit", str(src), "--plan", str(plan_file), "--out-dir", str(out)]),
                0,
            )
            plan = json.loads(plan_file.read_text(encoding="utf-8"))
            report = audit_plan(src, plan, out)
            self.assertTrue(report["ok"])
            self.assertEqual(report["verified_archives"], 1)
            self.assertEqual(report["checked_sources"], 2)  # doc.txt + dup1.bin; dup2.bin deduped
            self.assertEqual(
                cli_main(
                    [
                        "restore",
                        str(out / "pack-001.enc.zip"),
                        "--receipt",
                        str(out / "pack-001.receipt.json"),
                        "--dest",
                        str(dst),
                        "--passphrase-file",
                        str(key_file),
                        "--min-free-headroom",
                        "1",
                    ]
                ),
                0,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)

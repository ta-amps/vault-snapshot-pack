"""Command-line interface for vault-snapshot-pack."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .packer import (
    DEFAULT_CHUNK_BYTES,
    DEFAULT_CHUNK_FILES,
    DEFAULT_DEDUP_THRESHOLD,
    DEFAULT_DISK_RESERVE_BYTES,
    audit_plan,
    pack_archive,
    restore_archive,
)
from .planner import build_plan, scan_tree
from .snapshot import DEFAULT_SQLITE_PAGES, load_redact_rules


def _read_passphrase(args: argparse.Namespace) -> bytes | None:
    if getattr(args, "unencrypted", False):
        return None
    if args.passphrase_file:
        return Path(args.passphrase_file).read_bytes().strip()
    if args.passphrase_env:
        val = os.environ.get(args.passphrase_env, "")
        if not val:
            raise ValueError(f"Environment variable {args.passphrase_env!r} is empty or unset.")
        return val.encode("utf-8")
    raise ValueError("Provide --passphrase-file, --passphrase-env, or --unencrypted.")


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        prog="vault-snapshot-pack",
        description="Offline-verified AES-256 ZIP backup packer with live SQLite snapshots.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="Scan a directory and emit a deduped chunk plan JSON.")
    p_plan.add_argument("source", type=Path)
    p_plan.add_argument("--out", required=True, type=Path)
    p_plan.add_argument("--omit", action="append", default=[])
    p_plan.add_argument("--dedup-threshold", type=int, default=DEFAULT_DEDUP_THRESHOLD)
    p_plan.add_argument("--max-chunk-bytes", type=int, default=DEFAULT_CHUNK_BYTES)
    p_plan.add_argument("--max-chunk-files", type=int, default=DEFAULT_CHUNK_FILES)

    p_pack = sub.add_parser("pack", help="Pack all batches in a plan into verified ZIPs.")
    p_pack.add_argument("source", type=Path)
    p_pack.add_argument("--plan", required=True, type=Path)
    p_pack.add_argument("--out-dir", required=True, type=Path)
    p_pack.add_argument("--redact-config", type=Path, default=None)
    p_pack.add_argument("--passphrase-file", type=Path, default=None)
    p_pack.add_argument("--passphrase-env", type=str, default=None)
    p_pack.add_argument("--unencrypted", action="store_true")
    p_pack.add_argument("--min-free-bytes", type=int, default=DEFAULT_DISK_RESERVE_BYTES)
    p_pack.add_argument("--sqlite-pages", type=int, default=DEFAULT_SQLITE_PAGES)

    p_rest = sub.add_parser("restore", help="Verify receipt and extract an archive safely.")
    p_rest.add_argument("archive", type=Path)
    p_rest.add_argument("--receipt", required=True, type=Path)
    p_rest.add_argument("--dest", required=True, type=Path)
    p_rest.add_argument("--passphrase-file", type=Path, default=None)
    p_rest.add_argument("--passphrase-env", type=str, default=None)
    p_rest.add_argument("--unencrypted", action="store_true")
    p_rest.add_argument("--min-free-headroom", type=int, default=1_000_000_000)

    p_aud = sub.add_parser("audit", help="Verify plan coverage, sources, and archive SHA-256.")
    p_aud.add_argument("source", type=Path)
    p_aud.add_argument("--plan", required=True, type=Path)
    p_aud.add_argument("--out-dir", required=True, type=Path)

    args = parser.parse_args(argv)

    if args.command == "plan":
        records = scan_tree(args.source, omit_globs=args.omit)
        plan = build_plan(
            records,
            dedup_threshold=args.dedup_threshold,
            max_chunk_bytes=args.max_chunk_bytes,
            max_chunk_files=args.max_chunk_files,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(plan["stats"], indent=2))
        return 0

    if args.command == "pack":
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        rules = load_redact_rules(args.redact_config)
        pass_bytes = _read_passphrase(args)
        receipts = []
        for batch in plan["batches"]:
            receipts.append(
                pack_archive(
                    batch["label"],
                    args.source,
                    batch["files"],
                    args.out_dir,
                    passphrase=pass_bytes,
                    min_free_bytes=args.min_free_bytes,
                    redact_rules=rules,
                    sqlite_pages=args.sqlite_pages,
                )
            )
        print(json.dumps({"packed_batches": len(receipts), "receipts": receipts}, indent=2))
        return 0

    if args.command == "restore":
        pass_bytes = _read_passphrase(args)
        extracted = restore_archive(
            args.archive,
            args.receipt,
            args.dest,
            passphrase=pass_bytes,
            min_free_headroom=args.min_free_headroom,
        )
        print(json.dumps({"restored_to": str(extracted)}))
        return 0

    if args.command == "audit":
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        report = audit_plan(args.source, plan, args.out_dir)
        print(json.dumps(report, indent=2))
        return 0 if report["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

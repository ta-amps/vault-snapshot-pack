# vault-snapshot-pack

Offline-verified **AES-256 WinZip (`WZ_AES`)** backup packer in Python with consistent live SQLite snapshotting, configurable table redaction, `O_NOFOLLOW` symlink defense, SHA-256 content deduplication, mid-read mutation detection, and a disk-space safety reserve.

## Why this exists

Ordinary archive tools copy live SQLite WAL databases byte-by-byte (producing torn snapshots), silently archive files that mutate mid-read, follow symlinks outside the backup root, or fill the local disk until the OS stalls. `vault-snapshot-pack` enforces deterministic safety gates before promoting any archive:

| Guard / Parameter | Default Value | Behavior |
| --- | --- | --- |
| Encryption | `WZ_AES` **256-bit** (`pyzipper`) | Encrypts every member; read-back asserts `flag_bits & 1` on 100% of entries |
| SQLite online backup | **4,096 pages** (`0.2 s` sleep) | Read-only `?mode=ro` URI + `sqlite3.Connection.backup()` + `PRAGMA quick_check == ('ok',)` |
| SQLite table redaction | User JSON (`--redact-config`) | Deletes configured tables in temp snapshot + `VACUUM`; source DB stays untouched |
| Content deduplication | **`≥ 200,000 bytes` (`200 KB`)** | SHA-256 dedup with zero chained copies; smaller files stay standalone |
| Archive batch limits | **`190,000,000 bytes` (`190 MB`)** / **`2,000` files** | Splits large queues deterministically across numbered batches |
| Disk-space reserve | **`3,500,000,000 bytes` (`3.5 GB`)** | Aborts with `DiskSpaceError` before creating any `.part` file |
| Symlink & traversal guard | `os.O_NOFOLLOW` + root check | Refuses symlinks, `..` components, and zip-slip restore targets |
| Mid-read mutation guard | `fstat()` size + `mtime_ns` | Raises `FileMutatedError` and deletes `.part` if a source file changes mid-stream |
| Read-back SHA-256 check | **2 MiB** streaming chunks | Reopens `.part`, decrypts every member, verifies SHA-256 before atomic `os.replace()` |

## Install

Requires Python 3.11+ and `pyzipper>=0.3.6`:

```bash
pip install -e .
```

## CLI Usage

```bash
# 1. Scan a folder and build a SHA-256 deduplicated, 190 MB / 2,000-file chunk plan
vault-snapshot-pack plan ./my-workspace --out ./staging/plan.json

# 2. Pack batches into WZ_AES-256 encrypted ZIPs with optional SQLite table redaction
vault-snapshot-pack pack ./my-workspace \
  --plan ./staging/plan.json \
  --out-dir ./staging/packed \
  --passphrase-file ./staging/passphrase.txt \
  --redact-config ./redact-rules.json

# 3. Audit source immutability, partition coverage, and archive outer SHA-256
vault-snapshot-pack audit ./my-workspace --plan ./staging/plan.json --out-dir ./staging/packed

# 4. Verify outer receipt SHA-256 and extract with per-file SHA-256 checks
vault-snapshot-pack restore ./staging/packed/pack-001.enc.zip \
  --receipt ./staging/packed/pack-001.receipt.json \
  --dest ./restored \
  --passphrase-file ./staging/passphrase.txt
```

Example `redact-rules.json` (user-supplied; no hardcoded database names exist in the library):

```json
{
  "tables_by_pattern": {
    "*.db": ["session_tokens", "ephemeral_kv"]
  }
}
```

## Verification (2026-12-29)

Run the offline synthetic verification suite (uses temporary directories only; touches zero user files or network):

```bash
python3 -m unittest -v tests/test_vault_snapshot.py
```

Verified on `2026-12-29` (Python 3.11.15, SQLite 3.50.4, `pyzipper` 0.4.0):

- **7/7 tests pass** in `< 1.0 s` offline with zero external fixtures.
- **Live WAL SQLite snapshot**: captures all **41 rows** (including an uncheckpointed WAL commit) via `4,096`-page `db.backup()`, strips **10** configured `session_tokens` rows + `ephemeral_kv` with `VACUUM`, confirms `PRAGMA quick_check == ('ok',)` and `0` redacted marker bytes in the restored file while leaving the live source DB untouched (`10` rows intact).
- **Symlink & traversal refusal**: confirms `O_NOFOLLOW` raises `OSError` on symlinks, `pack_archive` rejects symlinks and `..` paths, and `scan_tree` skips symlinks cleanly.
- **Mid-read mutation catch**: mutating a **65,536-byte** file mid-stream triggers `FileMutatedError` and leaves **0** `.part`, `.enc.zip`, or `.receipt.json` artifacts.
- **Deduplication & chunking**: deduplicates **2** identical **224,000-byte** (`≥ 200 KB`) copies (`448,000 bytes` saved) while keeping **100,000-byte** duplicates separate; splits **2,001** files across **2** batches (`2,000` + `1`) and two **100,000,000-byte** files across **2** batches under the **190,000,000-byte** cap.
- **AES-256 read-back & tamper proof**: verifies `ZIP_DEFLATED` on text vs `ZIP_STORED` on `.mp4`, `WZ_AES` 256-bit `flag_bits & 1`, wrong-passphrase rejection, single-bit archive tamper rejection (`IntegrityError`), byte-identical restore, and idempotent re-pack resume.
- **Disk-reserve floor**: rejects packing when free disk space (`3,000,000,000 bytes`) falls below the **`3,500,000,000-byte` (`3.5 GB`)** reserve before creating any `.part` file.

## License

MIT License — see [LICENSE](LICENSE).

"""Online WAL-safe SQLite backup utility for DELTA production operations."""

from __future__ import annotations

import argparse
import sqlite3
from datetime import UTC, datetime
from pathlib import Path


def backup_database(
    source_path: Path,
    backup_dir: Path,
    *,
    retain_count: int = 14,
) -> Path:
    if not source_path.exists():
        raise FileNotFoundError(f"Source database does not exist: {source_path}")
    if retain_count < 1:
        raise ValueError("retain_count must be at least 1.")

    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    dest_path = backup_dir / f"delta_backup_{stamp}.sqlite3"

    src_conn = sqlite3.connect(source_path, timeout=10.0)
    dst_conn = sqlite3.connect(dest_path)
    try:
        with dst_conn:
            src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    # Prune oldest backups beyond retain_count
    snapshots = sorted(
        backup_dir.glob("delta_backup_*.sqlite3"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for old in snapshots[retain_count:]:
        old.unlink(missing_ok=True)

    return dest_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Create an online WAL-safe SQLite backup.")
    parser.add_argument("--source", type=Path, default=Path("data/delta.sqlite3"))
    parser.add_argument("--dest-dir", type=Path, default=Path("backups/sqlite"))
    parser.add_argument("--retain", type=int, default=14)
    args = parser.parse_args()
    out = backup_database(args.source, args.dest_dir, retain_count=args.retain)
    print(f"Created SQLite backup: {out}")


if __name__ == "__main__":
    main()

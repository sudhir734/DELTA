"""Repeatable, idempotent SQLite -> PostgreSQL migration & verification utility for DELTA.

Features:
- Opens source SQLite strictly read-only (?mode=ro) so original DB is never modified.
- Initializes PostgreSQL schema v11 in safe parent-before-child FK topological order.
- Migrates rows in bounded transactions with ON CONFLICT DO NOTHING retry safety.
- Resets identity sequences cleanly after preserving historical IDs.
- Supports --dry-run (source audit) and --verify-only (table/row/PK/aggregate parity).
- Never logs database credentials or raw secrets.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sqlite3
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from database.connection import Database
from database.postgres_schema import POSTGRES_SCHEMA_STATEMENTS

logger = logging.getLogger("delta.migrate")

_TABLE_NAME_RE = re.compile(r"CREATE TABLE IF NOT EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)")
_IDENTITY_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+BIGINT\s+GENERATED\s+BY\s+DEFAULT\s+AS\s+IDENTITY\b",
    re.IGNORECASE | re.MULTILINE,
)


def mask_dsn(dsn: str) -> str:
    """Return a log-safe PostgreSQL DSN with credentials redacted."""
    try:
        parts = urlsplit(dsn)
        host_part = parts.hostname or ""
        if parts.port:
            host_part = f"{host_part}:{parts.port}"
        if parts.username:
            netloc = f"{parts.username}:***@{host_part}" if host_part else f"{parts.username}:***"
        else:
            netloc = host_part
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))
    except ValueError:
        return "<redacted-dsn>"


def extract_topological_tables() -> tuple[list[str], dict[str, str]]:
    """Return PostgreSQL tables in creation/FK order and identity columns per table."""
    tables: list[str] = []
    identity_cols: dict[str, str] = {}
    for stmt in POSTGRES_SCHEMA_STATEMENTS:
        m_tbl = _TABLE_NAME_RE.search(stmt)
        if not m_tbl:
            continue
        t = m_tbl.group(1)
        if t == "delta_schema_version":
            continue
        tables.append(t)
        m_id = _IDENTITY_RE.search(stmt)
        if m_id:
            identity_cols[t] = m_id.group(1)
    return tables, identity_cols


def _open_sqlite_readonly(sqlite_path: Path) -> sqlite3.Connection:
    resolved = sqlite_path.expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"SQLite source database not found: {resolved}")
    uri = f"file:{resolved.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def _sqlite_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    rows = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    return [str(r["name"]) for r in rows]


def _sqlite_pk_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    rows = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    pks = [r for r in rows if int(r["pk"]) > 0]
    pks.sort(key=lambda r: int(r["pk"]))
    return [str(r["name"]) for r in pks]


def _sqlite_fk_integrity_ok(conn: sqlite3.Connection) -> list[tuple[Any, ...]]:
    return [tuple(r) for r in conn.execute("PRAGMA foreign_key_check").fetchall()]


@dataclass
class MigrationSummary:
    dry_run: bool
    verify_only: bool
    source_path: str
    target_dsn_masked: str
    tables_checked: int = 0
    total_source_rows: int = 0
    total_inserted_or_attempted: int = 0
    table_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    table_details: dict[str, dict[str, Any]] = field(default_factory=dict)
    aggregate_parity: dict[str, dict[str, Any]] = field(default_factory=dict)
    mismatches: list[str] = field(default_factory=list)
    fk_violations: list[tuple[Any, ...]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.mismatches and not self.fk_violations


def _collect_sqlite_aggregates(conn: sqlite3.Connection) -> dict[str, Any]:
    scans_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt,
               COALESCE(SUM(risk_score), 0) AS sum_risk,
               COUNT(DISTINCT telegram_user_id) AS distinct_tg_users,
               COUNT(DISTINCT api_identity) AS distinct_api_ids
        FROM scans
        """
    ).fetchone()
    alerts_row = conn.execute("SELECT COUNT(*) AS cnt FROM monitoring_alerts").fetchone()
    inv_row = conn.execute("SELECT COUNT(*) AS cnt FROM investigations").fetchone()
    vuln_row = conn.execute("SELECT COUNT(*) AS cnt FROM vulnerability_assessments").fetchone()
    return {
        "scans_count": int(scans_row["cnt"]),
        "scans_risk_sum": int(scans_row["sum_risk"]),
        "scans_distinct_tg_users": int(scans_row["distinct_tg_users"]),
        "scans_distinct_api_ids": int(scans_row["distinct_api_ids"]),
        "monitoring_alerts_count": int(alerts_row["cnt"]),
        "investigations_count": int(inv_row["cnt"]),
        "vulnerability_assessments_count": int(vuln_row["cnt"]),
    }


def _collect_target_aggregates(conn: Any) -> dict[str, Any]:
    scans_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt,
               COALESCE(SUM(risk_score), 0) AS sum_risk,
               COUNT(DISTINCT telegram_user_id) AS distinct_tg_users,
               COUNT(DISTINCT api_identity) AS distinct_api_ids
        FROM scans
        """
    ).fetchone()
    alerts_row = conn.execute("SELECT COUNT(*) AS cnt FROM monitoring_alerts").fetchone()
    inv_row = conn.execute("SELECT COUNT(*) AS cnt FROM investigations").fetchone()
    vuln_row = conn.execute("SELECT COUNT(*) AS cnt FROM vulnerability_assessments").fetchone()
    return {
        "scans_count": int(scans_row["cnt"]),
        "scans_risk_sum": int(scans_row["sum_risk"]),
        "scans_distinct_tg_users": int(scans_row["distinct_tg_users"]),
        "scans_distinct_api_ids": int(scans_row["distinct_api_ids"]),
        "monitoring_alerts_count": int(alerts_row["cnt"]),
        "investigations_count": int(inv_row["cnt"]),
        "vulnerability_assessments_count": int(vuln_row["cnt"]),
    }


def run_migration(
    sqlite_path: Path,
    *,
    database_url: str | None = None,
    batch_size: int = 500,
    dry_run: bool = False,
    verify_only: bool = False,
) -> MigrationSummary:
    if batch_size < 1 or batch_size > 5000:
        raise ValueError("batch_size must be between 1 and 5000.")
    if not dry_run and not database_url:
        raise ValueError("database_url (or --dry-run) is required.")

    tables, identity_cols = extract_topological_tables()
    masked_target = mask_dsn(database_url) if database_url else "<dry-run-no-target>"
    summary = MigrationSummary(
        dry_run=dry_run,
        verify_only=verify_only,
        source_path=str(sqlite_path),
        target_dsn_masked=masked_target,
    )

    sqlite_conn = _open_sqlite_readonly(sqlite_path)
    target_db: Database | None = None
    try:
        src_version = int(sqlite_conn.execute("PRAGMA user_version").fetchone()[0])
        if src_version != 11:
            summary.mismatches.append(
                f"Expected SQLite schema user_version=11, found {src_version}."
            )

        summary.fk_violations = _sqlite_fk_integrity_ok(sqlite_conn)
        src_aggs = _collect_sqlite_aggregates(sqlite_conn)
        summary.aggregate_parity["source"] = src_aggs

        src_table_rows: dict[str, int] = {}
        for t in tables:
            cnt = int(sqlite_conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0])
            src_table_rows[t] = cnt
            summary.total_source_rows += cnt
            summary.tables_checked += 1
            summary.table_counts[t] = {"source": cnt, "target": cnt if dry_run else 0}
            if dry_run:
                summary.table_details[t] = {
                    "source": cnt,
                    "target": cnt,
                    "missing_rows": 0,
                    "duplicate_rows": 0,
                    "status": "DRY_RUN_OK",
                }

        if dry_run:
            summary.aggregate_parity["target"] = dict(src_aggs)
            return summary

        assert database_url is not None
        target_db = Database(database_url, pool_min_size=1, pool_max_size=2)
        if not verify_only:
            target_db.initialize()

            # Migrate each table in FK topological order with batched ON CONFLICT DO NOTHING inserts
            for t in tables:
                cols = _sqlite_columns(sqlite_conn, t)
                if not cols:
                    continue
                col_list = ", ".join(f'"{c}"' for c in cols)
                placeholders = ", ".join("?" for _ in cols)
                insert_sql = (
                    f'INSERT INTO "{t}" ({col_list}) VALUES ({placeholders}) '
                    "ON CONFLICT DO NOTHING"
                )
                select_sql = f'SELECT {col_list} FROM "{t}"'
                cursor = sqlite_conn.execute(select_sql)
                while True:
                    batch = cursor.fetchmany(batch_size)
                    if not batch:
                        break
                    param_rows: Sequence[tuple[Any, ...]] = [
                        tuple(row[c] for c in cols) for row in batch
                    ]
                    with target_db.connection() as pg_conn, pg_conn:
                        pg_conn.executemany(insert_sql, param_rows)
                    summary.total_inserted_or_attempted += len(batch)

            # Reset PostgreSQL identity sequences safely to preserve future auto-IDs
            with target_db.connection() as pg_conn, pg_conn:
                for t, id_col in identity_cols.items():
                    max_row = pg_conn.execute(
                        f'SELECT MAX("{id_col}") AS m FROM "{t}"'
                    ).fetchone()
                    max_val = max_row["m"] if max_row else None
                    if max_val is not None:
                        pg_conn.execute(
                            f"SELECT setval(pg_get_serial_sequence('{t}', '{id_col}'), ?, true)",
                            (int(max_val),),
                        )

        # Verification pass: per-table row counts, single & composite PK parity, and key aggregate sums
        with target_db.connection() as pg_conn:
            for t in tables:
                tgt_cnt = int(
                    pg_conn.execute(f'SELECT COUNT(*) AS cnt FROM "{t}"').fetchone()["cnt"]
                )
                src_cnt = src_table_rows[t]
                summary.table_counts[t] = {"source": src_cnt, "target": tgt_cnt}
                missing_cnt = 0
                dup_cnt = max(0, tgt_cnt - src_cnt)
                table_ok = True

                if tgt_cnt < src_cnt:
                    table_ok = False
                    summary.mismatches.append(
                        f"Table {t}: target rows ({tgt_cnt}) < source rows ({src_cnt})."
                    )
                elif tgt_cnt != src_cnt:
                    table_ok = False
                    summary.mismatches.append(
                        f"Table {t}: row count mismatch source={src_cnt}, target={tgt_cnt}."
                    )

                if src_cnt > 0:
                    pks = _sqlite_pk_columns(sqlite_conn, t)
                    if pks:
                        pk_cols_sql = ", ".join(f'"{pk}"' for pk in pks)
                        src_pks = {
                            tuple(r[pk] for pk in pks)
                            for r in sqlite_conn.execute(f'SELECT {pk_cols_sql} FROM "{t}"').fetchall()
                        }
                        tgt_pks = {
                            tuple(r[pk] for pk in pks)
                            for r in pg_conn.execute(f'SELECT {pk_cols_sql} FROM "{t}"').fetchall()
                        }
                        missing = src_pks - tgt_pks
                        missing_cnt = len(missing)
                        if missing:
                            table_ok = False
                            summary.mismatches.append(
                                f"Table {t}: {missing_cnt} primary key(s) missing in target."
                            )

                summary.table_details[t] = {
                    "source": src_cnt,
                    "target": tgt_cnt,
                    "missing_rows": missing_cnt,
                    "duplicate_rows": dup_cnt,
                    "status": "OK" if table_ok else "MISMATCH",
                }

            tgt_aggs = _collect_target_aggregates(pg_conn)
            summary.aggregate_parity["target"] = tgt_aggs
            for metric, s_val in src_aggs.items():
                t_val = tgt_aggs.get(metric)
                if t_val != s_val:
                    summary.mismatches.append(
                        f"Aggregate mismatch '{metric}': source={s_val}, target={t_val}."
                    )

        return summary
    finally:
        sqlite_conn.close()
        if target_db is not None:
            target_db.close()


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Migrate DELTA SQLite data cleanly to PostgreSQL.")
    parser.add_argument("--sqlite-path", type=Path, default=Path("data/delta.sqlite3"))
    parser.add_argument("--database-url", type=str, default=os.getenv("DATABASE_URL", ""))
    parser.add_argument("--batch-size", type=int, default=500)
    parser.add_argument("--dry-run", action="store_true", help="Audit source SQLite without writing Postgres.")
    parser.add_argument("--verify-only", action="store_true", help="Verify parity without inserting rows.")
    parser.add_argument("--report-file", type=Path, default=None, help="Optional JSON parity report path.")
    args = parser.parse_args(argv)

    dsn = args.database_url.strip() or None
    summary = run_migration(
        args.sqlite_path,
        database_url=dsn,
        batch_size=args.batch_size,
        dry_run=args.dry_run,
        verify_only=args.verify_only,
    )
    if args.report_file is not None:
        args.report_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "ok": summary.ok,
            "dry_run": summary.dry_run,
            "verify_only": summary.verify_only,
            "source_path": summary.source_path,
            "target_dsn_masked": summary.target_dsn_masked,
            "tables_checked": summary.tables_checked,
            "total_source_rows": summary.total_source_rows,
            "total_inserted_or_attempted": summary.total_inserted_or_attempted,
            "aggregate_parity": summary.aggregate_parity,
            "table_details": summary.table_details,
            "mismatches": summary.mismatches,
            "fk_violation_count": len(summary.fk_violations),
        }
        args.report_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"Migration status={'OK' if summary.ok else 'FAILED'} "
        f"tables={summary.tables_checked} source_rows={summary.total_source_rows} "
        f"inserted={summary.total_inserted_or_attempted} target={summary.target_dsn_masked}"
    )
    if summary.mismatches:
        for err in summary.mismatches:
            print(f"MISMATCH: {err}")
    if summary.fk_violations:
        print(f"FK VIOLATIONS: {len(summary.fk_violations)}")
    return 0 if summary.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

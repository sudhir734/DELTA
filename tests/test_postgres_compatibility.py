import re
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from bot.config import Settings
from database.connection import (
    Database,
    DatabaseError,
    DbRow,
    _normalize_params,
    _PgConnectionWrapper,
    _translate_qmark_sql,
)
from database.postgres_schema import POSTGRES_SCHEMA_STATEMENTS, SCHEMA_VERSION


def test_postgres_schema_covers_all_51_tables_52_indexes_and_fk_order():
    assert SCHEMA_VERSION == 11
    seen_tables: set[str] = set()
    table_names: list[str] = []
    index_names: list[str] = []

    for stmt in POSTGRES_SCHEMA_STATEMENTS:
        m_tbl = re.search(r"CREATE TABLE IF NOT EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)", stmt)
        if m_tbl:
            t = m_tbl.group(1)
            table_names.append(t)
            for ref in re.findall(r"REFERENCES\s+([A-Za-z_][A-Za-z0-9_]*)", stmt):
                if ref != t:
                    assert ref in seen_tables, f"Table {t} references {ref} before creation"
            seen_tables.add(t)
            assert "AUTOINCREMENT" not in stmt.upper()
            assert "json_valid" not in stmt.lower()
            continue

        m_idx = re.search(r"CREATE (?:UNIQUE )?INDEX IF NOT EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)", stmt)
        if m_idx:
            index_names.append(m_idx.group(1))

    # 51 application tables + delta_schema_version tracking table
    assert "delta_schema_version" in seen_tables
    assert len(table_names) == 52
    assert len(index_names) == 52


def test_qmark_translator_preserves_string_literals_and_escapes_percent():
    sql = "SELECT '?' AS q, name FROM t WHERE id = ? AND note LIKE '%' || ? AND msg = 'a''?''b'"
    translated = _translate_qmark_sql(sql)
    assert translated == (
        "SELECT '?' AS q, name FROM t WHERE id = %s AND note LIKE '%%' || %s AND msg = 'a''?''b'"
    )


def test_db_row_supports_key_and_index_lookup_and_utc_timestamp_normalization():
    ist = timezone(timedelta(hours=5, minutes=30))
    dt = datetime(2026, 12, 18, 15, 0, 0, tzinfo=ist)
    row = DbRow([("id", "scan-1"), ("created_at", dt), ("cnt", 7)])

    assert row["id"] == "scan-1"
    assert row[0] == "scan-1"
    assert row["created_at"] == "2026-12-18T09:30:00+00:00"
    assert row[1] == "2026-12-18T09:30:00+00:00"
    assert row["cnt"] == 7
    assert row[2] == 7


def test_normalize_params_coerces_bool_flags_to_int():
    assert _normalize_params((True, False, "abc", 42, None)) == (1, 0, "abc", 42, None)


def test_database_dialect_detection_and_sql_helpers(tmp_path):
    sqlite_db = Database(tmp_path / "local.sqlite3")
    assert sqlite_db.dialect == "sqlite"
    assert sqlite_db.is_postgres is False
    assert sqlite_db.sql_utc_date("created_at") == "substr(created_at, 1, 10)"
    assert sqlite_db.sql_ts_cmp("created_at", ">=") == "julianday(created_at) >= julianday(?)"
    sqlite_db.close()

    pg_db = Database("postgresql://user:secret@127.0.0.1:5432/delta", pool_min_size=1, pool_max_size=3)
    assert pg_db.dialect == "postgresql"
    assert pg_db.is_postgres is True
    assert pg_db.sql_utc_date("created_at") == "to_char((created_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD')"
    assert pg_db.sql_ts_cmp("created_at", ">=") == "(created_at)::timestamptz >= (?)::timestamptz"


def test_pg_connection_wrapper_transaction_commit_and_rollback():
    events: list[str] = []

    class FakeCursor:
        def __init__(self):
            self.rowcount = 1
            self.description = [("one",)]

        def fetchone(self):
            return (1,)

        def fetchall(self):
            return [(1,)]

        def executemany(self, sql, seq):
            events.append(f"executemany:{sql}:{len(seq)}")

    class FakeRawConn:
        info = SimpleNamespace(transaction_status=0)

        def execute(self, sql, params):
            events.append(f"execute:{sql}:{params}")
            return FakeCursor()

        def cursor(self):
            return FakeCursor()

        def commit(self):
            events.append("commit")

        def rollback(self):
            events.append("rollback")

    wrapper = _PgConnectionWrapper(FakeRawConn())
    with wrapper:
        res = wrapper.execute("SELECT 1 WHERE flag = ?", (True,)).fetchone()
        assert res[0] == 1
    assert "execute:SELECT 1 WHERE flag = %s:(1,)" in events
    assert events[-1] == "commit"

    events.clear()
    with pytest.raises(RuntimeError), wrapper:
        wrapper.execute("DELETE FROM t WHERE id = ?", ("x",))
        raise RuntimeError("boom")
    assert events[-1] == "rollback"


def test_database_url_settings_validation(monkeypatch, tmp_path):
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@/delta?host=/cloudsql/proj:asia-south1:inst")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "fallback.sqlite3"))
    monkeypatch.setenv("DB_POOL_MIN_SIZE", "2")
    monkeypatch.setenv("DB_POOL_MAX_SIZE", "6")
    s = Settings.from_env(require_telegram_token=False)
    assert s.database_url == "postgresql://u:p@/delta?host=/cloudsql/proj:asia-south1:inst"
    assert s.db_pool_min_size == 2
    assert s.db_pool_max_size == 6

    monkeypatch.setenv("DATABASE_URL", "mysql://bad/db")
    with pytest.raises(ValueError, match="DATABASE_URL"):
        Settings.from_env(require_telegram_token=False)

    # Bad DSN fails safely without leaking secret string in DatabaseError
    bad_db = Database("postgresql://deltauser:supersecretpassword@127.0.0.1:1/nonexistent?connect_timeout=1")
    with pytest.raises(DatabaseError) as exc_info:
        bad_db.initialize()
    assert "supersecretpassword" not in str(exc_info.value)
    bad_db.close()

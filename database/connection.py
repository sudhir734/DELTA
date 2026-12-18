import contextlib
import logging
import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Self

logger = logging.getLogger(__name__)

_BUSY_TIMEOUT_MS = 5000
_SCHEMA_VERSION = 11


class DatabaseError(RuntimeError):
    pass


def _normalize_db_value(value: Any) -> Any:
    if isinstance(value, datetime):
        norm = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        return norm.isoformat()
    return value


class DbRow(dict[str, Any]):
    """Dictionary row supporting both column-name and positional integer indexing."""

    def __init__(self, pairs: Sequence[tuple[str, Any]]) -> None:
        super().__init__((k, _normalize_db_value(v)) for k, v in pairs)
        self._ordered_keys = tuple(self.keys())

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return super().__getitem__(self._ordered_keys[key])
        return super().__getitem__(key)


def _translate_qmark_sql(sql: str) -> str:
    """Translate SQLite '?' placeholders outside string literals to psycopg '%s'."""
    out: list[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            if in_single and i + 1 < n and sql[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            in_single = not in_single
        elif not in_single and ch == "?":
            out.append("%s")
        elif ch == "%":
            out.append("%%")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _normalize_params(params: Sequence[Any] | None) -> tuple[Any, ...]:
    if not params:
        return ()
    return tuple(
        int(p) if isinstance(p, bool) else p
        for p in params
    )


def _make_pg_row(description: Any, values: Sequence[Any] | None) -> DbRow | None:
    if values is None:
        return None
    if not description:
        return DbRow([(f"col_{idx}", val) for idx, val in enumerate(values)])
    cols = [getattr(col, "name", col[0]) for col in description]
    return DbRow(list(zip(cols, values, strict=True)))


class _PgCursorWrapper:
    def __init__(self, cursor: Any) -> None:
        self._cursor = cursor

    @property
    def rowcount(self) -> int:
        return int(self._cursor.rowcount)

    def fetchone(self) -> DbRow | None:
        row = self._cursor.fetchone()
        return _make_pg_row(self._cursor.description, row)

    def fetchall(self) -> list[DbRow]:
        rows = self._cursor.fetchall()
        desc = self._cursor.description
        return [
            r for r in (_make_pg_row(desc, row) for row in rows) if r is not None
        ]


class _PgConnectionWrapper:
    def __init__(self, conn: Any) -> None:
        self._conn = conn
        self._tx_depth = 0

    @property
    def in_transaction(self) -> bool:
        try:
            import psycopg

            return self._conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE
        except Exception:  # noqa: BLE001
            return self._tx_depth > 0

    def execute(self, sql: str, params: Sequence[Any] = ()) -> _PgCursorWrapper:
        if params:
            translated = _translate_qmark_sql(sql)
            cur = self._conn.execute(translated, _normalize_params(params))
        else:
            cur = self._conn.execute(sql)
        return _PgCursorWrapper(cur)

    def executemany(
        self, sql: str, seq_of_params: Sequence[Sequence[Any]]
    ) -> _PgCursorWrapper:
        translated = _translate_qmark_sql(sql)
        cur = self._conn.cursor()
        cur.executemany(
            translated,
            [_normalize_params(p) for p in seq_of_params],
        )
        return _PgCursorWrapper(cur)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def __enter__(self) -> Self:
        self._tx_depth += 1
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        self._tx_depth = max(0, self._tx_depth - 1)
        if self._tx_depth == 0:
            if exc_type is not None:
                self._conn.rollback()
            else:
                self._conn.commit()


class Database:
    def __init__(
        self,
        database_path: str | Path,
        *,
        pool_min_size: int = 1,
        pool_max_size: int = 5,
    ) -> None:
        raw = str(database_path).strip()
        self._is_postgres = raw.lower().startswith(("postgresql://", "postgres://"))
        self._dialect: Literal["sqlite", "postgresql"] = (
            "postgresql" if self._is_postgres else "sqlite"
        )
        self._dsn = raw if self._is_postgres else ""
        self._pool_min_size = max(1, pool_min_size)
        self._pool_max_size = max(self._pool_min_size, pool_max_size)
        self._pg_pool: Any = None
        self._pg_pool_lock = threading.Lock()

        self.path = (
            Path("data/delta.sqlite3")
            if self._is_postgres
            else Path(database_path).expanduser()
        )
        self._dir_ensured = False
        self._local = threading.local()
        self._connections_lock = threading.Lock()
        self._tracked_connections: list[sqlite3.Connection] = []

    @property
    def dialect(self) -> Literal["sqlite", "postgresql"]:
        return self._dialect

    @property
    def is_postgres(self) -> bool:
        return self._is_postgres

    def sql_utc_date(self, column_expr: str) -> str:
        """Return portable YYYY-MM-DD UTC extraction SQL expression."""
        if self._is_postgres:
            return f"to_char(({column_expr}) AT TIME ZONE 'UTC', 'YYYY-MM-DD')"
        return f"substr({column_expr}, 1, 10)"

    def sql_ts_cmp(self, column_expr: str, op: Literal[">=", "<="]) -> str:
        """Return portable UTC timestamp comparison predicate with 1 placeholder."""
        if self._is_postgres:
            return f"({column_expr})::timestamptz {op} (?)::timestamptz"
        return f"julianday({column_expr}) {op} julianday(?)"

    def _get_or_open_pg_pool(self) -> Any:
        if self._pg_pool is not None:
            return self._pg_pool
        with self._pg_pool_lock:
            if self._pg_pool is not None:
                return self._pg_pool
            try:
                from psycopg_pool import ConnectionPool
            except ImportError as exc:
                raise DatabaseError(
                    "PostgreSQL driver (psycopg-pool) is not installed."
                ) from exc
            self._pg_pool = ConnectionPool(
                self._dsn,
                min_size=self._pool_min_size,
                max_size=self._pool_max_size,
                timeout=10.0,
                kwargs={"autocommit": False, "prepare_threshold": None},
                open=True,
            )
            return self._pg_pool

    def _get_or_open_connection(self) -> sqlite3.Connection:
        connection: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if connection is not None:
            return connection

        if not self._dir_ensured:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._dir_ensured = True

        connection = sqlite3.connect(
            self.path,
            timeout=_BUSY_TIMEOUT_MS / 1000,
            check_same_thread=False,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
        connection.execute("PRAGMA temp_store = MEMORY")
        connection.execute("PRAGMA cache_size = -16384")
        self._local.conn = connection
        with self._connections_lock:
            self._tracked_connections.append(connection)
        return connection

    def _discard_thread_connection(self) -> None:
        connection: sqlite3.Connection | None = getattr(self._local, "conn", None)
        self._local.conn = None
        if connection is None:
            return
        with self._connections_lock:
            if connection in self._tracked_connections:
                self._tracked_connections.remove(connection)
        with contextlib.suppress(sqlite3.Error):
            connection.close()

    def close(self) -> None:
        """Close all tracked SQLite connections or PostgreSQL connection pool."""
        if self._pg_pool is not None:
            pool = self._pg_pool
            self._pg_pool = None
            with contextlib.suppress(Exception):
                pool.close()
        self._local.conn = None
        with self._connections_lock:
            conns = list(self._tracked_connections)
            self._tracked_connections.clear()
        for conn in conns:
            with contextlib.suppress(sqlite3.Error):
                conn.close()

    def __del__(self) -> None:
        self.close()

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self._is_postgres:
            try:
                import psycopg

                pool = self._get_or_open_pg_pool()
                with pool.connection() as raw_conn:
                    wrapper = _PgConnectionWrapper(raw_conn)
                    try:
                        yield wrapper
                    except (OSError, psycopg.Error) as exc:
                        with contextlib.suppress(psycopg.Error):
                            raw_conn.rollback()
                        logger.error(
                            "PostgreSQL operation failed (%s).",
                            type(exc).__name__,
                        )
                        raise DatabaseError(
                            "The scan database operation failed."
                        ) from exc
            except DatabaseError:
                raise
            except Exception as exc:
                logger.error(
                    "PostgreSQL connection failed (%s).",
                    type(exc).__name__,
                )
                raise DatabaseError(
                    "The scan database operation failed."
                ) from exc
            return

        connection = None
        try:
            connection = self._get_or_open_connection()
            yield connection
        except (OSError, sqlite3.Error) as exc:
            if connection is not None:
                with contextlib.suppress(sqlite3.Error):
                    if connection.in_transaction:
                        connection.rollback()
                self._discard_thread_connection()
            logger.error(
                "SQLite operation failed (%s).",
                type(exc).__name__,
            )
            raise DatabaseError("The scan database operation failed.") from exc

    def _initialize_postgres(self) -> None:
        from database.postgres_schema import (
            POSTGRES_SCHEMA_STATEMENTS,
            SCHEMA_VERSION,
        )

        with self.connection() as connection, connection:
            connection.execute("SELECT pg_advisory_xact_lock(44150011)")
            for stmt in POSTGRES_SCHEMA_STATEMENTS:
                connection.execute(stmt)
            row = connection.execute(
                "SELECT MAX(version) AS ver FROM delta_schema_version"
            ).fetchone()
            current_ver = int(row["ver"]) if row and row["ver"] is not None else 0
            if current_ver > SCHEMA_VERSION:
                raise DatabaseError(
                    "The scan database schema is newer than this application."
                )
            if current_ver < SCHEMA_VERSION:
                connection.execute(
                    """
                    INSERT INTO delta_schema_version (version)
                    VALUES (?)
                    ON CONFLICT (version) DO NOTHING
                    """,
                    (SCHEMA_VERSION,),
                )

    def initialize(self) -> None:
        if self._is_postgres:
            self._initialize_postgres()
            return

        with self.connection() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = NORMAL")
            current_version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
            if current_version > _SCHEMA_VERSION:
                raise DatabaseError(
                    "The scan database schema is newer than this application."
                )
            if current_version == 0:
                self._migrate_to_version_1(connection)
                current_version = 1
            if current_version == 1:
                self._migrate_to_version_2(connection)
                current_version = 2
            if current_version == 2:
                self._migrate_to_version_3(connection)
                current_version = 3
            if current_version == 3:
                self._migrate_to_version_4(connection)
                current_version = 4
            if current_version == 4:
                self._migrate_to_version_5(connection)
                current_version = 5
            if current_version == 5:
                self._migrate_to_version_6(connection)
                current_version = 6
            if current_version == 6:
                self._migrate_to_version_7(connection)
                current_version = 7
            if current_version == 7:
                self._migrate_to_version_8(connection)
                current_version = 8
            if current_version == 8:
                self._migrate_to_version_9(connection)
                current_version = 9
            if current_version == 9:
                self._migrate_to_version_10(connection)
                current_version = 10
            if current_version == 10:
                self._migrate_to_version_11(connection)

    def ping(self) -> bool:
        with self.connection() as connection:
            row = connection.execute("SELECT 1").fetchone()
            return row is not None and row[0] == 1

    @staticmethod
    def _migrate_to_version_1(
        connection: sqlite3.Connection,
    ) -> None:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY NOT NULL,
                    telegram_user_id INTEGER NOT NULL CHECK (telegram_user_id > 0),
                    target TEXT NOT NULL CHECK (length(target) BETWEEN 1 AND 2048),
                    target_type TEXT NOT NULL
                        CHECK (target_type IN ('URL', 'DOMAIN', 'IP')),
                    risk_score INTEGER
                        CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
                    risk_category TEXT NOT NULL
                        CHECK (risk_category IN (
                            'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'
                        )),
                    confidence TEXT
                        CHECK (
                            confidence IS NULL OR
                            confidence IN ('HIGH', 'MEDIUM', 'LOW')
                        ),
                    provider_results TEXT NOT NULL
                        CHECK (json_valid(provider_results)),
                    scan_status TEXT NOT NULL
                        CHECK (scan_status IN ('completed', 'failed', 'partial')),
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_scans_user_created
                ON scans (telegram_user_id, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_scans_created
                ON scans (created_at DESC)
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_target ON scans (target)"
            )
            connection.execute("PRAGMA user_version = 1")

    @staticmethod
    def _migrate_to_version_2(
        connection: sqlite3.Connection,
    ) -> None:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS provider_cache (
                    provider_name TEXT NOT NULL,
                    target_type TEXT NOT NULL
                        CHECK (target_type IN ('url', 'domain', 'ip')),
                    normalized_target TEXT NOT NULL
                        CHECK (length(normalized_target) BETWEEN 1 AND 2048),
                    response_payload TEXT NOT NULL
                        CHECK (json_valid(response_payload)),
                    cached_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (provider_name, target_type, normalized_target)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_provider_cache_expires
                ON provider_cache (expires_at)
                """
            )
            connection.execute("PRAGMA user_version = 2")

    @staticmethod
    def _migrate_to_version_3(
        connection: sqlite3.Connection,
    ) -> None:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scans_v3 (
                    id TEXT PRIMARY KEY NOT NULL,
                    telegram_user_id INTEGER
                        CHECK (telegram_user_id IS NULL OR telegram_user_id > 0),
                    api_identity TEXT
                        CHECK (
                            api_identity IS NULL OR
                            length(api_identity) BETWEEN 1 AND 128
                        ),
                    target TEXT NOT NULL CHECK (length(target) BETWEEN 1 AND 2048),
                    target_type TEXT NOT NULL
                        CHECK (target_type IN ('URL', 'DOMAIN', 'IP')),
                    risk_score INTEGER
                        CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
                    risk_category TEXT NOT NULL
                        CHECK (risk_category IN (
                            'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'
                        )),
                    confidence TEXT
                        CHECK (
                            confidence IS NULL OR
                            confidence IN ('HIGH', 'MEDIUM', 'LOW')
                        ),
                    provider_results TEXT NOT NULL
                        CHECK (json_valid(provider_results)),
                    scan_status TEXT NOT NULL
                        CHECK (scan_status IN ('completed', 'failed', 'partial')),
                    created_at TEXT NOT NULL,
                    CHECK (
                        (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                        OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                    )
                )
                """
            )
            connection.execute(
                """
                INSERT INTO scans_v3 (
                    id, telegram_user_id, api_identity, target, target_type,
                    risk_score, risk_category, confidence, provider_results,
                    scan_status, created_at
                )
                SELECT
                    id, telegram_user_id, NULL, target, target_type,
                    risk_score, risk_category, confidence, provider_results,
                    scan_status, created_at
                FROM scans
                """
            )
            connection.execute("DROP TABLE scans")
            connection.execute("ALTER TABLE scans_v3 RENAME TO scans")
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_scans_user_created
                ON scans (telegram_user_id, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_scans_api_identity_created
                ON scans (api_identity, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_scans_created
                ON scans (created_at DESC)
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_target ON scans (target)"
            )
            connection.execute("PRAGMA user_version = 3")

    @staticmethod
    def _migrate_to_version_4(
        connection: sqlite3.Connection,
    ) -> None:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS intel_cache (
                    provider_name TEXT NOT NULL,
                    target_type TEXT NOT NULL
                        CHECK (target_type IN ('url', 'domain', 'ip')),
                    normalized_target TEXT NOT NULL
                        CHECK (length(normalized_target) BETWEEN 1 AND 2048),
                    response_payload TEXT NOT NULL
                        CHECK (json_valid(response_payload)),
                    cached_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (provider_name, target_type, normalized_target)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_intel_cache_expires
                ON intel_cache (expires_at)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS domain_intel_reports (
                    scan_id TEXT PRIMARY KEY NOT NULL
                        REFERENCES scans(id) ON DELETE CASCADE,
                    normalized_target TEXT NOT NULL
                        CHECK (length(normalized_target) BETWEEN 1 AND 2048),
                    intel_payload TEXT NOT NULL
                        CHECK (json_valid(intel_payload)),
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_domain_intel_target
                ON domain_intel_reports (normalized_target, created_at DESC)
                """
            )
            connection.execute("PRAGMA user_version = 4")

    @staticmethod
    def _migrate_to_version_5(
        connection: sqlite3.Connection,
    ) -> None:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS discovery_scans (
                    id TEXT PRIMARY KEY NOT NULL,
                    telegram_user_id INTEGER
                        CHECK (telegram_user_id IS NULL OR telegram_user_id > 0),
                    api_identity TEXT
                        CHECK (
                            api_identity IS NULL OR
                            length(api_identity) BETWEEN 1 AND 128
                        ),
                    submitted_target TEXT NOT NULL
                        CHECK (length(submitted_target) BETWEEN 1 AND 2048),
                    root_domain TEXT NOT NULL
                        CHECK (length(root_domain) BETWEEN 1 AND 253),
                    discovery_status TEXT NOT NULL
                        CHECK (discovery_status IN ('completed', 'partial', 'failed')),
                    subdomain_count INTEGER NOT NULL CHECK (subdomain_count >= 0),
                    url_count INTEGER NOT NULL CHECK (url_count >= 0),
                    endpoint_count INTEGER NOT NULL CHECK (endpoint_count >= 0),
                    report_json TEXT NOT NULL
                        CHECK (json_valid(report_json)),
                    created_at TEXT NOT NULL,
                    CHECK (
                        (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                        OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_discovery_scans_user_created
                ON discovery_scans (telegram_user_id, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_discovery_scans_api_created
                ON discovery_scans (api_identity, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_discovery_scans_domain
                ON discovery_scans (root_domain, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS discovery_assets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    discovery_id TEXT NOT NULL
                        REFERENCES discovery_scans(id) ON DELETE CASCADE,
                    asset_type TEXT NOT NULL
                        CHECK (asset_type IN (
                            'subdomain',
                            'public_url',
                            'api_endpoint',
                            'javascript_endpoint',
                            'sitemap_entry',
                            'interesting_path'
                        )),
                    value TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 2048),
                    hostname TEXT,
                    related_ip TEXT,
                    source TEXT NOT NULL,
                    confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
                    http_status INTEGER,
                    evidence TEXT,
                    discovered_at TEXT NOT NULL,
                    UNIQUE (discovery_id, asset_type, value)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_discovery_assets_scan_type
                ON discovery_assets (discovery_id, asset_type)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS discovery_cache (
                    provider_name TEXT NOT NULL,
                    root_domain TEXT NOT NULL
                        CHECK (length(root_domain) BETWEEN 1 AND 253),
                    cache_key TEXT NOT NULL
                        CHECK (length(cache_key) BETWEEN 1 AND 2048),
                    response_payload TEXT NOT NULL
                        CHECK (json_valid(response_payload)),
                    cached_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (provider_name, root_domain, cache_key)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_discovery_cache_expires
                ON discovery_cache (expires_at)
                """
            )
            connection.execute("PRAGMA user_version = 5")

    @staticmethod
    def _migrate_to_version_6(
        connection: sqlite3.Connection,
    ) -> None:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS cve_records (
                    cve_id TEXT PRIMARY KEY NOT NULL
                        CHECK (cve_id LIKE 'CVE-%'),
                    cvss_score REAL
                        CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)),
                    cvss_severity TEXT,
                    epss_score REAL
                        CHECK (epss_score IS NULL OR (epss_score >= 0 AND epss_score <= 1)),
                    kev_listed INTEGER NOT NULL CHECK (kev_listed IN (0, 1)),
                    record_json TEXT NOT NULL CHECK (json_valid(record_json)),
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_cve_records_kev_score
                ON cve_records (kev_listed DESC, cvss_score DESC)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS vuln_provider_cache (
                    provider_name TEXT NOT NULL,
                    cache_key TEXT NOT NULL
                        CHECK (length(cache_key) BETWEEN 1 AND 2048),
                    response_payload TEXT NOT NULL
                        CHECK (json_valid(response_payload)),
                    cached_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (provider_name, cache_key)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_vuln_cache_expires
                ON vuln_provider_cache (expires_at)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS vulnerability_assessments (
                    id TEXT PRIMARY KEY NOT NULL,
                    telegram_user_id INTEGER
                        CHECK (telegram_user_id IS NULL OR telegram_user_id > 0),
                    api_identity TEXT
                        CHECK (
                            api_identity IS NULL OR
                            length(api_identity) BETWEEN 1 AND 128
                        ),
                    target TEXT NOT NULL CHECK (length(target) BETWEEN 1 AND 2048),
                    assessment_status TEXT NOT NULL
                        CHECK (assessment_status IN ('completed', 'partial', 'failed')),
                    finding_count INTEGER NOT NULL CHECK (finding_count >= 0),
                    kev_count INTEGER NOT NULL CHECK (kev_count >= 0),
                    highest_priority INTEGER
                        CHECK (highest_priority IS NULL OR highest_priority BETWEEN 0 AND 100),
                    report_json TEXT NOT NULL CHECK (json_valid(report_json)),
                    created_at TEXT NOT NULL,
                    CHECK (
                        (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                        OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_vuln_assess_user_created
                ON vulnerability_assessments (telegram_user_id, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_vuln_assess_api_created
                ON vulnerability_assessments (api_identity, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_vuln_assess_target
                ON vulnerability_assessments (target, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS vulnerability_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    assessment_id TEXT NOT NULL
                        REFERENCES vulnerability_assessments(id) ON DELETE CASCADE,
                    cve_id TEXT NOT NULL,
                    asset_identifier TEXT NOT NULL,
                    vendor TEXT,
                    product TEXT,
                    detected_version TEXT,
                    match_confidence TEXT NOT NULL CHECK (match_confidence IN (
                        'confirmed_version_match',
                        'probable_product_match',
                        'possible_technology_match',
                        'insufficient_evidence'
                    )),
                    cvss_score REAL,
                    cvss_severity TEXT,
                    epss_score REAL,
                    kev_listed INTEGER NOT NULL CHECK (kev_listed IN (0, 1)),
                    delta_priority_score INTEGER NOT NULL CHECK (delta_priority_score BETWEEN 0 AND 100),
                    delta_priority_level TEXT NOT NULL,
                    finding_json TEXT NOT NULL CHECK (json_valid(finding_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (assessment_id, cve_id, asset_identifier)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_vuln_findings_priority
                ON vulnerability_findings (assessment_id, delta_priority_score DESC, kev_listed DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_vuln_findings_cve
                ON vulnerability_findings (cve_id)
                """
            )
            connection.execute("PRAGMA user_version = 6")

    @staticmethod
    def _migrate_to_version_7(
        connection: sqlite3.Connection,
    ) -> None:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS repo_scans (
                    id TEXT PRIMARY KEY NOT NULL,
                    telegram_user_id INTEGER
                        CHECK (telegram_user_id IS NULL OR telegram_user_id > 0),
                    api_identity TEXT
                        CHECK (
                            api_identity IS NULL OR
                            length(api_identity) BETWEEN 1 AND 128
                        ),
                    submitted_target TEXT NOT NULL CHECK (length(submitted_target) BETWEEN 1 AND 2048),
                    owner TEXT NOT NULL CHECK (length(owner) BETWEEN 1 AND 100),
                    repo_name TEXT NOT NULL CHECK (length(repo_name) BETWEEN 1 AND 128),
                    full_name TEXT NOT NULL CHECK (length(full_name) BETWEEN 3 AND 256),
                    scan_status TEXT NOT NULL
                        CHECK (scan_status IN ('completed', 'partial', 'failed')),
                    risk_score INTEGER
                        CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
                    risk_category TEXT NOT NULL
                        CHECK (risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
                    finding_count INTEGER NOT NULL CHECK (finding_count >= 0),
                    secret_count INTEGER NOT NULL CHECK (secret_count >= 0),
                    dependency_count INTEGER NOT NULL CHECK (dependency_count >= 0),
                    files_analyzed INTEGER NOT NULL CHECK (files_analyzed >= 0),
                    report_json TEXT NOT NULL CHECK (json_valid(report_json)),
                    created_at TEXT NOT NULL,
                    CHECK (
                        (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                        OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_repo_scans_user_created
                ON repo_scans (telegram_user_id, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_repo_scans_api_created
                ON repo_scans (api_identity, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_repo_scans_fullname
                ON repo_scans (full_name, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS repo_metadata (
                    scan_id TEXT PRIMARY KEY NOT NULL
                        REFERENCES repo_scans(id) ON DELETE CASCADE,
                    default_branch TEXT,
                    visibility TEXT,
                    primary_language TEXT,
                    stars_count INTEGER CHECK (stars_count IS NULL OR stars_count >= 0),
                    forks_count INTEGER CHECK (forks_count IS NULL OR forks_count >= 0),
                    size_kb INTEGER CHECK (size_kb IS NULL OR size_kb >= 0),
                    file_count INTEGER NOT NULL CHECK (file_count >= 0),
                    license_name TEXT,
                    source TEXT NOT NULL,
                    retrieved_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json))
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS repo_file_analyses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES repo_scans(id) ON DELETE CASCADE,
                    file_path TEXT NOT NULL CHECK (length(file_path) BETWEEN 1 AND 1024),
                    language TEXT,
                    file_size INTEGER CHECK (file_size IS NULL OR file_size >= 0),
                    sha256 TEXT,
                    analyzed INTEGER NOT NULL CHECK (analyzed IN (0, 1)),
                    skip_reason TEXT,
                    reputation_status TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, file_path)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_repo_files_scan
                ON repo_file_analyses (scan_id, analyzed)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS repo_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES repo_scans(id) ON DELETE CASCADE,
                    finding_category TEXT NOT NULL
                        CHECK (finding_category IN ('code', 'workflow', 'config', 'secret')),
                    rule_id TEXT NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 128),
                    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
                    severity TEXT NOT NULL
                        CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
                    file_path TEXT NOT NULL CHECK (length(file_path) BETWEEN 1 AND 1024),
                    line_number INTEGER CHECK (line_number IS NULL OR line_number >= 1),
                    masked_evidence TEXT NOT NULL,
                    finding_json TEXT NOT NULL CHECK (json_valid(finding_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, rule_id, file_path, line_number)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_repo_findings_scan_sev
                ON repo_findings (scan_id, severity, finding_category)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS repo_dependencies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES repo_scans(id) ON DELETE CASCADE,
                    manifest_path TEXT NOT NULL CHECK (length(manifest_path) BETWEEN 1 AND 1024),
                    ecosystem TEXT NOT NULL,
                    package_name TEXT NOT NULL CHECK (length(package_name) BETWEEN 1 AND 256),
                    declared_version TEXT,
                    normalized_version TEXT,
                    dep_json TEXT NOT NULL CHECK (json_valid(dep_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, manifest_path, package_name)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_repo_deps_scan
                ON repo_dependencies (scan_id, ecosystem)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS repo_hash_cache (
                    provider_name TEXT NOT NULL,
                    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
                    response_payload TEXT NOT NULL CHECK (json_valid(response_payload)),
                    cached_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (provider_name, sha256)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_repo_hash_cache_expires
                ON repo_hash_cache (expires_at)
                """
            )
            connection.execute("PRAGMA user_version = 7")

    @staticmethod
    def _migrate_to_version_8(
        connection: sqlite3.Connection,
    ) -> None:
        """Migrate v7 repo tables to preserve multi-version lockfile dependencies and multi-secret lines."""
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS repo_dependencies_v8 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES repo_scans(id) ON DELETE CASCADE,
                    manifest_path TEXT NOT NULL CHECK (length(manifest_path) BETWEEN 1 AND 1024),
                    ecosystem TEXT NOT NULL,
                    package_name TEXT NOT NULL CHECK (length(package_name) BETWEEN 1 AND 256),
                    declared_version TEXT NOT NULL DEFAULT '',
                    normalized_version TEXT,
                    dep_json TEXT NOT NULL CHECK (json_valid(dep_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, manifest_path, package_name, declared_version)
                )
                """
            )
            connection.execute(
                """
                INSERT INTO repo_dependencies_v8 (
                    id, scan_id, manifest_path, ecosystem, package_name,
                    declared_version, normalized_version, dep_json, created_at
                )
                SELECT
                    id, scan_id, manifest_path, ecosystem, package_name,
                    COALESCE(declared_version, ''), normalized_version, dep_json, created_at
                FROM repo_dependencies
                """
            )
            connection.execute("DROP TABLE repo_dependencies")
            connection.execute("ALTER TABLE repo_dependencies_v8 RENAME TO repo_dependencies")
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_repo_deps_scan
                ON repo_dependencies (scan_id, ecosystem)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS repo_findings_v8 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES repo_scans(id) ON DELETE CASCADE,
                    finding_category TEXT NOT NULL
                        CHECK (finding_category IN ('code', 'workflow', 'config', 'secret')),
                    rule_id TEXT NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 128),
                    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
                    severity TEXT NOT NULL
                        CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
                    file_path TEXT NOT NULL CHECK (length(file_path) BETWEEN 1 AND 1024),
                    line_number INTEGER CHECK (line_number IS NULL OR line_number >= 1),
                    masked_evidence TEXT NOT NULL,
                    finding_json TEXT NOT NULL CHECK (json_valid(finding_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, rule_id, file_path, line_number, masked_evidence)
                )
                """
            )
            connection.execute(
                """
                INSERT INTO repo_findings_v8 (
                    id, scan_id, finding_category, rule_id, title, severity,
                    confidence, file_path, line_number, masked_evidence,
                    finding_json, created_at
                )
                SELECT
                    id, scan_id, finding_category, rule_id, title, severity,
                    confidence, file_path, line_number, masked_evidence,
                    finding_json, created_at
                FROM repo_findings
                """
            )
            connection.execute("DROP TABLE repo_findings")
            connection.execute("ALTER TABLE repo_findings_v8 RENAME TO repo_findings")
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_repo_findings_scan_sev
                ON repo_findings (scan_id, severity, finding_category)
                """
            )
            connection.execute("PRAGMA user_version = 8")

    @staticmethod
    def _migrate_to_version_9(
        connection: sqlite3.Connection,
    ) -> None:
        """Create normalized M12 dependency graph, package registry cache, secret intel, and supply-chain tables."""
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS dependency_scans (
                    id TEXT PRIMARY KEY NOT NULL,
                    telegram_user_id INTEGER
                        CHECK (telegram_user_id IS NULL OR telegram_user_id > 0),
                    api_identity TEXT
                        CHECK (
                            api_identity IS NULL OR
                            length(api_identity) BETWEEN 1 AND 128
                        ),
                    submitted_target TEXT NOT NULL CHECK (length(submitted_target) BETWEEN 1 AND 2048),
                    full_name TEXT NOT NULL CHECK (length(full_name) BETWEEN 3 AND 256),
                    scan_status TEXT NOT NULL
                        CHECK (scan_status IN ('completed', 'partial', 'failed')),
                    overall_risk_score INTEGER
                        CHECK (overall_risk_score IS NULL OR overall_risk_score BETWEEN 0 AND 100),
                    overall_risk_category TEXT NOT NULL
                        CHECK (overall_risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                    dependency_risk_score INTEGER
                        CHECK (dependency_risk_score IS NULL OR dependency_risk_score BETWEEN 0 AND 100),
                    secret_exposure_score INTEGER
                        CHECK (secret_exposure_score IS NULL OR secret_exposure_score BETWEEN 0 AND 100),
                    supply_chain_score INTEGER
                        CHECK (supply_chain_score IS NULL OR supply_chain_score BETWEEN 0 AND 100),
                    direct_count INTEGER NOT NULL CHECK (direct_count >= 0),
                    transitive_count INTEGER NOT NULL CHECK (transitive_count >= 0),
                    vulnerable_count INTEGER NOT NULL CHECK (vulnerable_count >= 0),
                    secret_count INTEGER NOT NULL CHECK (secret_count >= 0),
                    supply_chain_count INTEGER NOT NULL CHECK (supply_chain_count >= 0),
                    report_json TEXT NOT NULL CHECK (json_valid(report_json)),
                    created_at TEXT NOT NULL,
                    CHECK (
                        (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                        OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_dep_scans_user_created
                ON dependency_scans (telegram_user_id, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_dep_scans_api_created
                ON dependency_scans (api_identity, created_at DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_dep_scans_fullname
                ON dependency_scans (full_name, created_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS dependency_nodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES dependency_scans(id) ON DELETE CASCADE,
                    node_id TEXT NOT NULL CHECK (length(node_id) BETWEEN 1 AND 512),
                    ecosystem TEXT NOT NULL,
                    package_name TEXT NOT NULL CHECK (length(package_name) BETWEEN 1 AND 256),
                    normalized_name TEXT NOT NULL CHECK (length(normalized_name) BETWEEN 1 AND 256),
                    declared_version TEXT NOT NULL DEFAULT '',
                    resolved_version TEXT NOT NULL DEFAULT '',
                    classification TEXT NOT NULL
                        CHECK (classification IN ('direct', 'transitive', 'unknown')),
                    scope TEXT NOT NULL,
                    source_manifest TEXT NOT NULL CHECK (length(source_manifest) BETWEEN 1 AND 1024),
                    resolution_status TEXT NOT NULL
                        CHECK (resolution_status IN ('resolved', 'unresolved', 'partial', 'conflict')),
                    node_json TEXT NOT NULL CHECK (json_valid(node_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, node_id)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_dep_nodes_scan_pkg
                ON dependency_nodes (scan_id, ecosystem, normalized_name)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS dependency_edges (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES dependency_scans(id) ON DELETE CASCADE,
                    parent_node_id TEXT NOT NULL,
                    child_node_id TEXT NOT NULL,
                    depth INTEGER NOT NULL CHECK (depth >= 0),
                    source_manifest TEXT NOT NULL,
                    edge_json TEXT NOT NULL CHECK (json_valid(edge_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, parent_node_id, child_node_id, source_manifest)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_dep_edges_scan
                ON dependency_edges (scan_id, depth)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS dependency_vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES dependency_scans(id) ON DELETE CASCADE,
                    node_id TEXT NOT NULL,
                    cve_id TEXT NOT NULL,
                    ecosystem TEXT NOT NULL,
                    package_name TEXT NOT NULL,
                    resolved_version TEXT NOT NULL DEFAULT '',
                    match_confidence TEXT NOT NULL,
                    kev_listed INTEGER NOT NULL CHECK (kev_listed IN (0, 1)),
                    delta_priority_score INTEGER NOT NULL CHECK (delta_priority_score BETWEEN 0 AND 100),
                    vuln_json TEXT NOT NULL CHECK (json_valid(vuln_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, node_id, cve_id)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_dep_vulns_scan_score
                ON dependency_vulnerabilities (scan_id, kev_listed DESC, delta_priority_score DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS package_metadata (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES dependency_scans(id) ON DELETE CASCADE,
                    ecosystem TEXT NOT NULL,
                    normalized_name TEXT NOT NULL,
                    latest_version TEXT,
                    deprecated INTEGER NOT NULL CHECK (deprecated IN (0, 1)),
                    source_registry TEXT NOT NULL,
                    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json)),
                    retrieved_at TEXT NOT NULL,
                    UNIQUE (scan_id, ecosystem, normalized_name)
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS package_registry_cache (
                    ecosystem TEXT NOT NULL,
                    normalized_name TEXT NOT NULL,
                    payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
                    cached_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (ecosystem, normalized_name)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_pkg_reg_cache_expires
                ON package_registry_cache (expires_at)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS secret_intelligence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES dependency_scans(id) ON DELETE CASCADE,
                    secret_type TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    file_path TEXT NOT NULL CHECK (length(file_path) BETWEEN 1 AND 1024),
                    line_number INTEGER CHECK (line_number IS NULL OR line_number >= 1),
                    confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
                    hmac_fingerprint TEXT NOT NULL CHECK (length(hmac_fingerprint) BETWEEN 8 AND 128),
                    masked_evidence TEXT NOT NULL,
                    duplicate_status TEXT NOT NULL CHECK (duplicate_status IN ('unique', 'duplicate_in_scan', 'duplicate_across_scans')),
                    secret_json TEXT NOT NULL CHECK (json_valid(secret_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, rule_id, file_path, line_number, hmac_fingerprint)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_secret_intel_scan
                ON secret_intelligence (scan_id, provider, confidence)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS secret_fingerprints (
                    tenant_scope TEXT NOT NULL,
                    hmac_fingerprint TEXT NOT NULL CHECK (length(hmac_fingerprint) BETWEEN 8 AND 128),
                    secret_type TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL CHECK (occurrence_count >= 1),
                    last_scan_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_scope, hmac_fingerprint)
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS supply_chain_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL
                        REFERENCES dependency_scans(id) ON DELETE CASCADE,
                    finding_id TEXT NOT NULL,
                    indicator_type TEXT NOT NULL,
                    package_name TEXT NOT NULL DEFAULT '',
                    ecosystem TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
                    confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
                    finding_json TEXT NOT NULL CHECK (json_valid(finding_json)),
                    created_at TEXT NOT NULL,
                    UNIQUE (scan_id, finding_id)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_supply_chain_scan_sev
                ON supply_chain_findings (scan_id, severity)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS dependency_risk_assessments (
                    scan_id TEXT PRIMARY KEY NOT NULL
                        REFERENCES dependency_scans(id) ON DELETE CASCADE,
                    overall_risk_score INTEGER
                        CHECK (overall_risk_score IS NULL OR overall_risk_score BETWEEN 0 AND 100),
                    overall_risk_category TEXT NOT NULL
                        CHECK (overall_risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                    dependency_risk_score INTEGER NOT NULL CHECK (dependency_risk_score BETWEEN 0 AND 100),
                    secret_exposure_score INTEGER NOT NULL CHECK (secret_exposure_score BETWEEN 0 AND 100),
                    supply_chain_score INTEGER NOT NULL CHECK (supply_chain_score BETWEEN 0 AND 100),
                    breakdown_json TEXT NOT NULL CHECK (json_valid(breakdown_json)),
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute("PRAGMA user_version = 9")

    @staticmethod
    def _migrate_to_version_10(
        connection: sqlite3.Connection,
    ) -> None:
        """Create normalized M13 Unified Intelligence & Investigation tables with tenant isolation."""
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS intelligence_entities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                    entity_id TEXT NOT NULL CHECK (length(entity_id) BETWEEN 3 AND 512),
                    entity_type TEXT NOT NULL,
                    display_value TEXT NOT NULL CHECK (length(display_value) BETWEEN 1 AND 512),
                    normalized_value TEXT NOT NULL CHECK (length(normalized_value) BETWEEN 1 AND 512),
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    sources_json TEXT NOT NULL CHECK (json_valid(sources_json)),
                    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json)),
                    UNIQUE (tenant_scope, entity_id)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_intel_entities_type
                ON intelligence_entities (tenant_scope, entity_type, normalized_value)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS intelligence_entity_aliases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_scope TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    alias_value TEXT NOT NULL CHECK (length(alias_value) BETWEEN 1 AND 512),
                    source_subsystem TEXT NOT NULL,
                    evidence_ref TEXT NOT NULL,
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_scope, entity_id)
                        REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                    UNIQUE (tenant_scope, entity_id, alias_value)
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS entity_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_scope TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    source_subsystem TEXT NOT NULL,
                    source_record_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
                    FOREIGN KEY (tenant_scope, entity_id)
                        REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                    UNIQUE (tenant_scope, entity_id, source_subsystem, source_record_id)
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS entity_relationships (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_scope TEXT NOT NULL,
                    relationship_id TEXT NOT NULL,
                    source_entity_id TEXT NOT NULL,
                    target_entity_id TEXT NOT NULL,
                    relationship_type TEXT NOT NULL,
                    observation_kind TEXT NOT NULL
                        CHECK (observation_kind IN ('observed', 'inferred', 'analyst_asserted')),
                    evidence_ref TEXT NOT NULL,
                    source_subsystem TEXT NOT NULL,
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    first_observed_at TEXT NOT NULL,
                    last_observed_at TEXT NOT NULL,
                    validity_status TEXT NOT NULL
                        CHECK (validity_status IN ('active', 'stale', 'disputed', 'retracted')),
                    explanation TEXT NOT NULL,
                    FOREIGN KEY (tenant_scope, source_entity_id)
                        REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                    FOREIGN KEY (tenant_scope, target_entity_id)
                        REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                    UNIQUE (tenant_scope, source_entity_id, target_entity_id, relationship_type, source_subsystem)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_entity_rels_src
                ON entity_relationships (tenant_scope, source_entity_id, relationship_type)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_entity_rels_tgt
                ON entity_relationships (tenant_scope, target_entity_id, relationship_type)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                    telegram_user_id INTEGER
                        CHECK (telegram_user_id IS NULL OR telegram_user_id > 0),
                    api_identity TEXT
                        CHECK (api_identity IS NULL OR length(api_identity) BETWEEN 1 AND 128),
                    owner_label TEXT NOT NULL CHECK (length(owner_label) BETWEEN 1 AND 128),
                    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 256),
                    description TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL
                        CHECK (status IN ('OPEN', 'IN_PROGRESS', 'REVIEW', 'CLOSED', 'ARCHIVED')),
                    priority TEXT NOT NULL
                        CHECK (priority IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
                    overall_risk_score INTEGER
                        CHECK (overall_risk_score IS NULL OR overall_risk_score BETWEEN 0 AND 100),
                    overall_risk_category TEXT NOT NULL DEFAULT 'UNKNOWN'
                        CHECK (overall_risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                    entity_count INTEGER NOT NULL DEFAULT 0 CHECK (entity_count >= 0),
                    evidence_count INTEGER NOT NULL DEFAULT 0 CHECK (evidence_count >= 0),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK (
                        (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                        OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_investigations_tenant_updated
                ON investigations (tenant_scope, updated_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigation_entities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    investigation_id TEXT NOT NULL
                        REFERENCES investigations(id) ON DELETE CASCADE,
                    tenant_scope TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    added_at TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'subject',
                    FOREIGN KEY (tenant_scope, entity_id)
                        REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                    UNIQUE (investigation_id, entity_id)
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigation_evidence (
                    evidence_id TEXT PRIMARY KEY NOT NULL,
                    investigation_id TEXT NOT NULL
                        REFERENCES investigations(id) ON DELETE CASCADE,
                    tenant_scope TEXT NOT NULL,
                    entity_id TEXT,
                    evidence_type TEXT NOT NULL,
                    source_subsystem TEXT NOT NULL,
                    source_record_ref TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    integrity_hash TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
                    UNIQUE (investigation_id, source_subsystem, source_record_ref, evidence_type, summary)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_inv_evidence_inv
                ON investigation_evidence (investigation_id, collected_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigation_timeline (
                    event_id TEXT PRIMARY KEY NOT NULL,
                    investigation_id TEXT NOT NULL
                        REFERENCES investigations(id) ON DELETE CASCADE,
                    tenant_scope TEXT NOT NULL,
                    entity_id TEXT,
                    event_type TEXT NOT NULL,
                    source_subsystem TEXT NOT NULL,
                    evidence_ref TEXT,
                    event_time TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL CHECK (json_valid(details_json)),
                    UNIQUE (investigation_id, event_type, source_subsystem, entity_id, event_time, summary)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_inv_timeline_chrono
                ON investigation_timeline (investigation_id, event_time DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigation_notes (
                    note_id TEXT PRIMARY KEY NOT NULL,
                    investigation_id TEXT NOT NULL
                        REFERENCES investigations(id) ON DELETE CASCADE,
                    tenant_scope TEXT NOT NULL,
                    author_label TEXT NOT NULL,
                    content TEXT NOT NULL CHECK (length(content) BETWEEN 1 AND 4000),
                    entity_id TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS correlation_results (
                    correlation_id TEXT PRIMARY KEY NOT NULL,
                    investigation_id TEXT REFERENCES investigations(id) ON DELETE CASCADE,
                    tenant_scope TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    source_entity_ids_json TEXT NOT NULL CHECK (json_valid(source_entity_ids_json)),
                    target_entity_ids_json TEXT NOT NULL CHECK (json_valid(target_entity_ids_json)),
                    evidence_summary TEXT NOT NULL,
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    explanation TEXT NOT NULL,
                    source_timestamps_json TEXT NOT NULL CHECK (json_valid(source_timestamps_json)),
                    correlated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_corr_results_inv
                ON correlation_results (investigation_id, correlated_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS unified_risk_assessments (
                    assessment_id TEXT PRIMARY KEY NOT NULL,
                    investigation_id TEXT NOT NULL
                        REFERENCES investigations(id) ON DELETE CASCADE,
                    tenant_scope TEXT NOT NULL,
                    overall_risk_score INTEGER
                        CHECK (overall_risk_score IS NULL OR overall_risk_score BETWEEN 0 AND 100),
                    overall_risk_category TEXT NOT NULL
                        CHECK (overall_risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    assessment_json TEXT NOT NULL CHECK (json_valid(assessment_json)),
                    assessed_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_unified_risk_inv
                ON unified_risk_assessments (investigation_id, assessed_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigation_reports (
                    report_id TEXT PRIMARY KEY NOT NULL,
                    investigation_id TEXT NOT NULL
                        REFERENCES investigations(id) ON DELETE CASCADE,
                    tenant_scope TEXT NOT NULL,
                    report_json TEXT NOT NULL CHECK (json_valid(report_json)),
                    generated_at TEXT NOT NULL
                )
                """
            )
            connection.execute("PRAGMA user_version = 10")

    @staticmethod
    def _migrate_to_version_11(
        connection: sqlite3.Connection,
    ) -> None:
        """Create M14 continuous monitoring, baseline, change, hunting, and alert tables."""
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitored_assets (
                    id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                    telegram_user_id INTEGER
                        CHECK (telegram_user_id IS NULL OR telegram_user_id > 0),
                    api_identity TEXT
                        CHECK (api_identity IS NULL OR length(api_identity) BETWEEN 1 AND 128),
                    owner_label TEXT NOT NULL CHECK (length(owner_label) BETWEEN 1 AND 128),
                    asset_type TEXT NOT NULL
                        CHECK (asset_type IN (
                            'domain', 'subdomain', 'ipv4', 'ipv6', 'asn',
                            'url', 'repository', 'software_package', 'organization'
                        )),
                    normalized_identifier TEXT NOT NULL CHECK (length(normalized_identifier) BETWEEN 1 AND 512),
                    display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 512),
                    description TEXT NOT NULL DEFAULT '',
                    importance TEXT NOT NULL DEFAULT 'medium'
                        CHECK (importance IN ('critical', 'high', 'medium', 'low')),
                    monitoring_status TEXT NOT NULL DEFAULT 'active'
                        CHECK (monitoring_status IN ('active', 'disabled', 'paused', 'pending_verification')),
                    ownership_status TEXT NOT NULL DEFAULT 'declared'
                        CHECK (ownership_status IN ('verified', 'declared', 'unverified')),
                    ownership_evidence TEXT NOT NULL DEFAULT '',
                    profile_id TEXT NOT NULL,
                    interval_hours INTEGER NOT NULL DEFAULT 24 CHECK (interval_hours BETWEEN 1 AND 720),
                    next_run_at TEXT,
                    last_attempted_at TEXT,
                    last_succeeded_at TEXT,
                    last_status TEXT NOT NULL DEFAULT 'never_run'
                        CHECK (last_status IN ('never_run', 'completed', 'partial', 'failed', 'running')),
                    last_risk_category TEXT NOT NULL DEFAULT 'UNKNOWN',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE (tenant_scope, asset_type, normalized_identifier),
                    CHECK (
                        (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                        OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_monitored_assets_tenant_due
                ON monitored_assets (tenant_scope, monitoring_status, next_run_at)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_profiles (
                    profile_id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
                    tier TEXT NOT NULL CHECK (tier IN ('BASIC', 'STANDARD', 'ADVANCED', 'CUSTOM')),
                    modules_json TEXT NOT NULL CHECK (json_valid(modules_json)),
                    interval_hours INTEGER NOT NULL CHECK (interval_hours BETWEEN 1 AND 720),
                    max_duration_seconds INTEGER NOT NULL CHECK (max_duration_seconds BETWEEN 10 AND 3600),
                    max_provider_requests INTEGER NOT NULL CHECK (max_provider_requests BETWEEN 1 AND 200),
                    sensitivity TEXT NOT NULL CHECK (sensitivity IN ('low', 'medium', 'high')),
                    alert_threshold TEXT NOT NULL
                        CHECK (alert_threshold IN ('INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                    max_retries INTEGER NOT NULL CHECK (max_retries BETWEEN 0 AND 10),
                    is_builtin INTEGER NOT NULL DEFAULT 0 CHECK (is_builtin IN (0, 1)),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_jobs (
                    job_id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL,
                    asset_id TEXT NOT NULL
                        REFERENCES monitored_assets(id) ON DELETE CASCADE,
                    profile_id TEXT NOT NULL,
                    trigger_type TEXT NOT NULL
                        CHECK (trigger_type IN ('scheduled', 'manual', 'hunt', 'recovery')),
                    status TEXT NOT NULL
                        CHECK (status IN ('PENDING', 'RUNNING', 'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')),
                    lock_token TEXT,
                    worker_id TEXT,
                    lease_expires_at TEXT,
                    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                    max_retries INTEGER NOT NULL DEFAULT 3 CHECK (max_retries BETWEEN 0 AND 10),
                    scheduled_for TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    error_message TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_mon_jobs_active_unique
                ON monitoring_jobs (asset_id, profile_id)
                WHERE status IN ('PENDING', 'RUNNING')
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_mon_jobs_tenant_created
                ON monitoring_jobs (tenant_scope, status, created_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_executions (
                    execution_id TEXT PRIMARY KEY NOT NULL,
                    job_id TEXT NOT NULL
                        REFERENCES monitoring_jobs(job_id) ON DELETE CASCADE,
                    tenant_scope TEXT NOT NULL,
                    asset_id TEXT NOT NULL
                        REFERENCES monitored_assets(id) ON DELETE CASCADE,
                    status TEXT NOT NULL CHECK (status IN ('COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')),
                    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
                    provider_requests_used INTEGER NOT NULL DEFAULT 0 CHECK (provider_requests_used >= 0),
                    changes_detected INTEGER NOT NULL DEFAULT 0 CHECK (changes_detected >= 0),
                    detections_triggered INTEGER NOT NULL DEFAULT 0 CHECK (detections_triggered >= 0),
                    alerts_created INTEGER NOT NULL DEFAULT 0 CHECK (alerts_created >= 0),
                    provider_statuses_json TEXT NOT NULL CHECK (json_valid(provider_statuses_json)),
                    errors_json TEXT NOT NULL CHECK (json_valid(errors_json)),
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_mon_exec_asset
                ON monitoring_executions (tenant_scope, asset_id, completed_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_baselines (
                    baseline_id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL,
                    asset_id TEXT NOT NULL
                        REFERENCES monitored_assets(id) ON DELETE CASCADE,
                    version INTEGER NOT NULL CHECK (version >= 1),
                    snapshot_hash TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL CHECK (json_valid(snapshot_json)),
                    source_refs_json TEXT NOT NULL CHECK (json_valid(source_refs_json)),
                    is_current INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
                    created_at TEXT NOT NULL,
                    UNIQUE (asset_id, version)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_mon_baselines_asset
                ON monitoring_baselines (tenant_scope, asset_id, version DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS asset_observations (
                    observation_id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL,
                    asset_id TEXT NOT NULL
                        REFERENCES monitored_assets(id) ON DELETE CASCADE,
                    execution_id TEXT
                        REFERENCES monitoring_executions(execution_id) ON DELETE SET NULL,
                    source_subsystem TEXT NOT NULL,
                    source_record_ref TEXT NOT NULL,
                    observation_type TEXT NOT NULL,
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
                    observed_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_asset_obs_asset
                ON asset_observations (tenant_scope, asset_id, observed_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS asset_changes (
                    change_id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL,
                    asset_id TEXT NOT NULL
                        REFERENCES monitored_assets(id) ON DELETE CASCADE,
                    execution_id TEXT
                        REFERENCES monitoring_executions(execution_id) ON DELETE SET NULL,
                    baseline_from_version INTEGER,
                    baseline_to_version INTEGER,
                    change_type TEXT NOT NULL,
                    source_subsystem TEXT NOT NULL,
                    evidence_ref TEXT NOT NULL,
                    previous_summary TEXT NOT NULL,
                    new_summary TEXT NOT NULL,
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    severity TEXT NOT NULL
                        CHECK (severity IN ('INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                    change_status TEXT NOT NULL DEFAULT 'NEW'
                        CHECK (change_status IN ('NEW', 'ACKNOWLEDGED', 'RESOLVED', 'FALSE_POSITIVE')),
                    first_observed_at TEXT NOT NULL,
                    detected_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_asset_changes_asset
                ON asset_changes (tenant_scope, asset_id, detected_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS threat_hunting_rules (
                    rule_id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
                    description TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL
                        CHECK (severity IN ('INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
                    rule_version INTEGER NOT NULL DEFAULT 1 CHECK (rule_version >= 1),
                    min_confidence TEXT NOT NULL
                        CHECK (min_confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    conditions_json TEXT NOT NULL CHECK (json_valid(conditions_json)),
                    data_sources_json TEXT NOT NULL CHECK (json_valid(data_sources_json)),
                    recommended_action TEXT NOT NULL,
                    is_builtin INTEGER NOT NULL DEFAULT 0 CHECK (is_builtin IN (0, 1)),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS threat_detections (
                    detection_id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL,
                    asset_id TEXT REFERENCES monitored_assets(id) ON DELETE CASCADE,
                    execution_id TEXT REFERENCES monitoring_executions(execution_id) ON DELETE SET NULL,
                    hunt_id TEXT,
                    detection_kind TEXT NOT NULL CHECK (detection_kind IN ('rule_match', 'anomaly')),
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL
                        CHECK (severity IN ('INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                    confidence TEXT NOT NULL
                        CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                    explanation TEXT NOT NULL,
                    evidence_json TEXT NOT NULL CHECK (json_valid(evidence_json)),
                    recommended_action TEXT NOT NULL,
                    dedup_key TEXT NOT NULL,
                    detected_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_threat_detections_tenant
                ON threat_detections (tenant_scope, detected_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_alerts (
                    alert_id TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL,
                    asset_id TEXT REFERENCES monitored_assets(id) ON DELETE CASCADE,
                    detection_id TEXT REFERENCES threat_detections(detection_id) ON DELETE SET NULL,
                    dedup_key TEXT NOT NULL,
                    severity TEXT NOT NULL
                        CHECK (severity IN ('INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                    priority_score INTEGER NOT NULL CHECK (priority_score BETWEEN 0 AND 100),
                    status TEXT NOT NULL
                        CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'SUPPRESSED', 'ESCALATED')),
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL CHECK (json_valid(evidence_refs_json)),
                    recommended_action TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL DEFAULT 1 CHECK (occurrence_count >= 1),
                    cooldown_until TEXT,
                    delivery_status TEXT NOT NULL DEFAULT 'pending'
                        CHECK (delivery_status IN ('pending', 'delivered', 'suppressed', 'failed')),
                    investigation_id TEXT,
                    acknowledged_by TEXT,
                    acknowledged_at TEXT,
                    resolved_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_mon_alerts_tenant
                ON monitoring_alerts (tenant_scope, status, created_at DESC)
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alert_delivery_history (
                    delivery_id TEXT PRIMARY KEY NOT NULL,
                    alert_id TEXT NOT NULL
                        REFERENCES monitoring_alerts(alert_id) ON DELETE CASCADE,
                    tenant_scope TEXT NOT NULL,
                    channel TEXT NOT NULL CHECK (channel IN ('telegram', 'n8n', 'api', 'internal')),
                    status TEXT NOT NULL CHECK (status IN ('delivered', 'suppressed', 'failed')),
                    detail TEXT NOT NULL DEFAULT '',
                    delivered_at TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_state (
                    state_key TEXT PRIMARY KEY NOT NULL,
                    tenant_scope TEXT NOT NULL,
                    state_json TEXT NOT NULL CHECK (json_valid(state_json)),
                    updated_at TEXT NOT NULL
                )
                """
            )

            connection.execute("PRAGMA user_version = 11")

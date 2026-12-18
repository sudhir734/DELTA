import hashlib
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from core.models import (
    AnalysisResult,
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    RiskCategory,
)
from database.connection import Database
from database.models import ScanStatus
from database.repository import ScanRepository
from tools import migrate_sqlite_to_postgres as mig


def test_mask_dsn_never_exposes_credentials():
    masked = mig.mask_dsn("postgresql://delta_app:SuperSecret99!@10.0.0.5:5432/delta_prod?sslmode=require")
    assert "SuperSecret99!" not in masked
    assert "delta_app:***@" in masked
    assert "delta_prod" in masked


def test_topological_table_extraction_covers_all_51_tables():
    tables, id_cols = mig.extract_topological_tables()
    assert len(tables) == 51
    assert "scans" in tables
    assert tables.index("scans") < tables.index("domain_intel_reports")
    assert tables.index("discovery_scans") < tables.index("discovery_assets")
    assert tables.index("vulnerability_assessments") < tables.index("vulnerability_findings")
    assert tables.index("monitored_assets") < tables.index("monitoring_alerts")
    assert "vulnerability_findings" in id_cols
    assert id_cols["vulnerability_findings"] == "id"


def test_dry_run_against_seed_sqlite_leaves_source_byte_identical(tmp_path):
    src = tmp_path / "seed.sqlite3"
    db = Database(src)
    repo = ScanRepository(db)
    repo.initialize()
    now = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
    repo.save_api_scan(
        "api_seed_1",
        AnalysisResult(
            scan_id="scan-dry-1",
            target="example.com",
            target_type="domain",
            scan_time=now,
            assessment=RiskAssessment(
                risk_score=15,
                category=RiskCategory.LOW,
                confidence=ConfidenceLevel.HIGH,
                reasons=["clean"],
                evidence_summary="clean",
                missing_sources=[],
            ),
            provider_results=[
                ProviderResult(
                    provider_name="virustotal",
                    target="example.com",
                    target_type="domain",
                    provider_status=ProviderStatus.SUCCESS,
                )
            ],
        ),
        scan_status=ScanStatus.COMPLETED,
    )
    db.close()

    before_sha = hashlib.sha256(src.read_bytes()).hexdigest()
    summary = mig.run_migration(src, dry_run=True)
    after_sha = hashlib.sha256(src.read_bytes()).hexdigest()

    assert before_sha == after_sha
    assert summary.ok is True
    assert summary.tables_checked == 51
    assert summary.total_source_rows == 1
    assert summary.table_counts["scans"] == {"source": 1, "target": 1}
    assert summary.aggregate_parity["source"]["scans_count"] == 1
    assert summary.aggregate_parity["source"]["scans_risk_sum"] == 15


def test_end_to_end_batched_migration_idempotent_retries_and_parity_check(tmp_path, monkeypatch):
    src = tmp_path / "source.sqlite3"
    dst = tmp_path / "target_sim.sqlite3"

    src_db = Database(src)
    src_repo = ScanRepository(src_db)
    src_repo.initialize()
    now = datetime(2026, 12, 18, 9, 15, tzinfo=UTC)
    for idx in range(5):
        src_repo.save_scan(
            1000 + idx,
            AnalysisResult(
                scan_id=f"mig-scan-{idx}",
                target=f"target{idx}.example",
                target_type="domain",
                scan_time=now,
                assessment=RiskAssessment(
                    risk_score=10 + idx,
                    category=RiskCategory.LOW,
                    confidence=ConfidenceLevel.HIGH,
                    reasons=["ok"],
                    evidence_summary="ok",
                    missing_sources=[],
                ),
                provider_results=[],
            ),
            scan_status=ScanStatus.COMPLETED,
        )
    # Seed a child row with identity ID to exercise setval sequence call & FK link
    with src_db.connection() as conn, conn:
        conn.execute(
            """
            INSERT INTO domain_intel_reports (scan_id, normalized_target, intel_payload, created_at)
            VALUES (?, ?, ?, ?)
            """,
            ("mig-scan-0", "target0.example", '{"dns":{"A":["93.184.216.34"]}}', now.isoformat()),
        )
    src_db.close()

    # Simulate PostgreSQL Database adapter backed by an independent SQLite file + intercept setval
    seq_calls: list[tuple[str, int]] = []

    class _SimPgTarget(Database):
        def __init__(self, _url: str, **_kwargs):
            super().__init__(dst)

        def initialize(self) -> None:
            super().initialize()

    monkeypatch.setattr(mig, "Database", _SimPgTarget)

    orig_conn_cm = _SimPgTarget.connection

    class _InterceptConn:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            return self._inner.__enter__()

        def __exit__(self, exc_type, exc, tb):
            return self._inner.__exit__(exc_type, exc, tb)

        def execute(self, sql: str, params=()):
            if "setval(" in sql:
                seq_calls.append((sql, params[0]))
                return SimpleNamespace(fetchone=lambda: None, fetchall=list)
            return self._inner.execute(sql, params)

        def executemany(self, sql: str, seq):
            return self._inner.executemany(sql, seq)

    from contextlib import contextmanager

    @contextmanager
    def _wrapped_connection(self):
        with orig_conn_cm(self) as inner:
            yield _InterceptConn(inner)

    monkeypatch.setattr(_SimPgTarget, "connection", _wrapped_connection)

    src_hash_before = hashlib.sha256(src.read_bytes()).hexdigest()

    # Pass 1: batched migration (batch_size=2 across 5 scans)
    sum1 = mig.run_migration(
        src,
        database_url="postgresql://delta:pw@localhost/delta",
        batch_size=2,
    )
    assert sum1.ok is True
    assert sum1.table_counts["scans"] == {"source": 5, "target": 5}
    assert sum1.table_counts["domain_intel_reports"] == {"source": 1, "target": 1}
    assert sum1.aggregate_parity["source"] == sum1.aggregate_parity["target"]
    assert hashlib.sha256(src.read_bytes()).hexdigest() == src_hash_before

    # Pass 2: safe retry (must stay 5 scans & 1 child row, zero duplicates!)
    sum2 = mig.run_migration(
        src,
        database_url="postgresql://delta:pw@localhost/delta",
        batch_size=2,
    )
    assert sum2.ok is True
    assert sum2.table_counts["scans"] == {"source": 5, "target": 5}

    # Verify parity catches tampering
    dst_db = Database(dst)
    with dst_db.connection() as conn, conn:
        conn.execute("DELETE FROM scans WHERE id = ?", ("mig-scan-4",))
    dst_db.close()

    sum3 = mig.run_migration(
        src,
        database_url="postgresql://delta:pw@localhost/delta",
        verify_only=True,
    )
    assert sum3.ok is False
    assert any("scans" in msg for msg in sum3.mismatches)

    with pytest.raises(ValueError, match="database_url"):
        mig.run_migration(src, dry_run=False)


def test_composite_pk_null_boolean_parity_and_report_file(tmp_path, monkeypatch):
    import json

    src = tmp_path / "comp_src.sqlite3"
    dst = tmp_path / "comp_dst.sqlite3"
    report_json = tmp_path / "mig_report.json"

    src_db = Database(src)
    src_db.initialize()
    now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC).isoformat()
    with src_db.connection() as conn, conn:
        # Composite PK table (provider_cache: provider_name, target_type, normalized_target)
        conn.execute(
            """
            INSERT INTO provider_cache
                (provider_name, target_type, normalized_target, response_payload, cached_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ("virustotal", "domain", "example.org", '{"ok":true}', now, now),
        )
        # Integer-boolean flag and JSON column in monitoring_profiles
        conn.execute(
            """
            INSERT INTO monitoring_profiles
                (profile_id, tenant_scope, name, tier, modules_json, interval_hours,
                 max_duration_seconds, max_provider_requests, sensitivity, alert_threshold,
                 max_retries, is_builtin, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "prof-test-1",
                "api_prof_test",
                "Quick Check",
                "CUSTOM",
                '["m8"]',
                24,
                30,
                10,
                "medium",
                "MEDIUM",
                2,
                1,
                now,
                now,
            ),
        )
    src_db.close()

    class _SimPgTarget(Database):
        def __init__(self, _url: str, **_kwargs):
            super().__init__(dst)

    monkeypatch.setattr(mig, "Database", _SimPgTarget)

    orig_conn_cm = _SimPgTarget.connection

    class _NoopSetval:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            return self._inner.__enter__()

        def __exit__(self, exc_type, exc, tb):
            return self._inner.__exit__(exc_type, exc, tb)

        def execute(self, sql: str, params=()):
            if "setval(" in sql:
                return SimpleNamespace(fetchone=lambda: None, fetchall=list)
            return self._inner.execute(sql, params)

        def executemany(self, sql: str, seq):
            return self._inner.executemany(sql, seq)

    from contextlib import contextmanager

    @contextmanager
    def _wrapped(self):
        with orig_conn_cm(self) as inner:
            yield _NoopSetval(inner)

    monkeypatch.setattr(_SimPgTarget, "connection", _wrapped)

    exit_code = mig.main([
        "--sqlite-path", str(src),
        "--database-url", "postgresql://delta_app:pw@localhost/delta",
        "--report-file", str(report_json),
    ])
    assert exit_code == 0
    report = json.loads(report_json.read_text(encoding="utf-8"))
    assert report["ok"] is True
    assert report["table_details"]["provider_cache"]["status"] == "OK"
    assert report["table_details"]["provider_cache"]["missing_rows"] == 0
    assert report["table_details"]["monitoring_profiles"]["source"] == 1

    # Tamper composite PK row in target and ensure verify_only catches it via composite PK check
    dst_db = Database(dst)
    with dst_db.connection() as conn, conn:
        conn.execute(
            "DELETE FROM provider_cache WHERE provider_name = ? AND target_type = ? AND normalized_target = ?",
            ("virustotal", "domain", "example.org"),
        )
    dst_db.close()

    verify_summary = mig.run_migration(
        src,
        database_url="postgresql://delta_app:pw@localhost/delta",
        verify_only=True,
    )
    assert verify_summary.ok is False
    assert verify_summary.table_details["provider_cache"]["missing_rows"] == 1
    assert verify_summary.table_details["provider_cache"]["status"] == "MISMATCH"

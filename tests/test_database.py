from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from core.models import (
    AnalysisResult,
    ConfidenceLevel,
    ProviderResult,
    ProviderStatus,
    RiskAssessment,
    RiskCategory,
)
from database.connection import Database, DatabaseError
from database.models import ScanStatus
from database.repository import ScanRepository
from database.vulnerability_repository import VulnerabilityRepository


def _analysis(*statuses: ProviderStatus) -> AnalysisResult:
    providers = [
        ProviderResult(
            provider_name=f"Provider {index}",
            target="example.com",
            target_type="domain",
            provider_status=status,
            malicious=0 if status == ProviderStatus.SUCCESS else None,
            suspicious=0 if status == ProviderStatus.SUCCESS else None,
        )
        for index, status in enumerate(statuses)
    ]
    return AnalysisResult(
        scan_id=str(uuid4()),
        scan_time=datetime.now(UTC),
        target="example.com",
        target_type="domain",
        provider_results=providers,
        assessment=RiskAssessment(
            risk_score=(
                10
                if statuses and statuses[0] == ProviderStatus.SUCCESS
                else None
            ),
            category=(
                RiskCategory.LOW
                if statuses and statuses[0] == ProviderStatus.SUCCESS
                else RiskCategory.UNKNOWN
            ),
            confidence=ConfidenceLevel.LOW,
            reasons=["No malicious detections do not prove safety."],
            evidence_summary="Mocked test evidence.",
            missing_sources=[],
        ),
    )


@pytest.fixture
def repository(tmp_path):
    repo = ScanRepository(Database(tmp_path / "data" / "test.sqlite3"))
    repo.initialize()
    return repo


def test_database_initialization_enables_wal_foreign_keys_and_indexes(
    tmp_path,
):
    database = Database(tmp_path / "data" / "scan.sqlite3")

    database.initialize()

    with database.connection() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 11
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        indexes = {
            row["name"]
            for row in connection.execute("PRAGMA index_list(scans)")
        }
        cache_indexes = {
            row["name"]
            for row in connection.execute("PRAGMA index_list(provider_cache)")
        }
        intel_cache_indexes = {
            row["name"]
            for row in connection.execute("PRAGMA index_list(intel_cache)")
        }
    assert {
        "idx_scans_user_created",
        "idx_scans_api_identity_created",
        "idx_scans_created",
        "idx_scans_target",
    } <= indexes
    assert "idx_provider_cache_expires" in cache_indexes
    assert "idx_intel_cache_expires" in intel_cache_indexes
    assert (tmp_path / "data").is_dir()


def test_save_scan_retrieve_and_persist_across_repository_instances(tmp_path):
    path = tmp_path / "persistent.sqlite3"
    first = ScanRepository(Database(path))
    first.initialize()
    analysis = _analysis(ProviderStatus.SUCCESS)

    saved = first.save_scan(111, analysis)
    second = ScanRepository(Database(path))
    found = second.get_scan_by_id(saved.id, 111)

    assert found == saved
    assert found is not None
    assert found.provider_results[0].malicious == 0
    assert found.scan_status == ScanStatus.COMPLETED


def test_history_is_user_scoped_and_paginated(repository):
    for _ in range(12):
        repository.save_scan(111, _analysis(ProviderStatus.SUCCESS))
    repository.save_scan(222, _analysis(ProviderStatus.SUCCESS))

    page_one = repository.get_user_scan_history(111, limit=10)
    page_two = repository.get_user_scan_history(111, limit=10, offset=10)

    assert repository.get_user_scan_count(111) == 12
    assert len(page_one) == 10
    assert len(page_two) == 2
    assert {record.telegram_user_id for record in page_one + page_two} == {111}
    assert len({record.id for record in page_one + page_two}) == 12
    assert repository.get_user_scan_history(222)[0].telegram_user_id == 222


def test_scan_access_delete_and_clear_enforce_ownership(repository):
    first = repository.save_scan(111, _analysis(ProviderStatus.SUCCESS))
    second = repository.save_scan(111, _analysis(ProviderStatus.SUCCESS))
    other_user = repository.save_scan(222, _analysis(ProviderStatus.SUCCESS))

    assert repository.get_scan_by_id(first.id, 222) is None
    assert repository.delete_user_scan(first.id, 222) is False
    assert repository.get_scan_by_id(first.id, 111) == first
    assert repository.delete_user_scan(first.id, 111) is True
    assert repository.clear_user_scan_history(111) == 1
    assert repository.get_scan_by_id(second.id, 111) is None
    assert repository.get_scan_by_id(other_user.id, 222) == other_user


def test_provider_failures_are_persisted_as_partial_or_failed(repository):
    partial = repository.save_scan(
        111,
        _analysis(ProviderStatus.SUCCESS, ProviderStatus.RATE_LIMITED),
    )
    failed = repository.save_scan(
        222,
        _analysis(ProviderStatus.NOT_FOUND),
    )

    assert partial.scan_status == ScanStatus.PARTIAL
    assert failed.scan_status == ScanStatus.FAILED
    assert failed.risk_score is None
    assert failed.risk_category == RiskCategory.UNKNOWN
    assert failed.provider_results[0].malicious is None


def test_invalid_stored_json_raises_safe_database_error(repository):
    analysis = _analysis(ProviderStatus.SUCCESS)
    saved = repository.save_scan(111, analysis)
    database = repository._database

    with database.connection() as connection:
        connection.execute("PRAGMA ignore_check_constraints = ON")
        with connection:
            connection.execute(
                "UPDATE scans SET provider_results = ? WHERE id = ?",
                ("{invalid-json", saved.id),
            )

    with pytest.raises(DatabaseError, match="invalid"):
        repository.get_scan_by_id(saved.id, 111)


def test_database_io_errors_are_wrapped_without_exposing_path(tmp_path):
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("unrelated file", encoding="utf-8")
    repository = ScanRepository(Database(blocker / "scans.sqlite3"))

    with pytest.raises(DatabaseError, match="database operation failed"):
        repository.initialize()


@pytest.mark.parametrize(
    ("limit", "offset"),
    [(0, 0), (101, 0), (10, -1)],
)
def test_invalid_pagination_values_are_rejected(repository, limit, offset):
    with pytest.raises(ValueError, match="pagination"):
        repository.get_user_scan_history(111, limit=limit, offset=offset)


def test_user_id_must_be_positive(repository):
    with pytest.raises(ValueError, match="user ID"):
        repository.get_user_scan_count(0)


def test_v1_database_migrates_to_v3_and_preserves_existing_scans(tmp_path):
    db_path = tmp_path / "legacy.sqlite3"
    database = Database(db_path)
    legacy_id = str(uuid4())
    with database.connection() as connection:
        Database._migrate_to_version_1(connection)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        with connection:
            connection.execute(
                """
                INSERT INTO scans (
                    id, telegram_user_id, target, target_type, risk_score,
                    risk_category, confidence, provider_results, scan_status,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    legacy_id,
                    111,
                    "example.com",
                    "DOMAIN",
                    10,
                    "LOW",
                    "LOW",
                    "[]",
                    "completed",
                    "2026-12-17T08:00:00+00:00",
                ),
            )

    database.initialize()
    repo = ScanRepository(database)

    with database.connection() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 11
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert {
        "scans",
        "provider_cache",
        "intel_cache",
        "domain_intel_reports",
        "discovery_scans",
        "discovery_assets",
        "discovery_cache",
        "cve_records",
        "vuln_provider_cache",
        "vulnerability_assessments",
        "vulnerability_findings",
    } <= tables
    migrated = repo.get_scan_by_id(legacy_id, 111)
    assert migrated is not None
    assert migrated.target == "example.com"
    assert migrated.api_identity is None


def test_api_scans_and_telegram_scans_are_strictly_isolated(repository):
    tg_saved = repository.save_scan(111, _analysis(ProviderStatus.SUCCESS))
    api_saved = repository.save_api_scan(
        "api_1234567890abcdef", _analysis(ProviderStatus.SUCCESS)
    )

    assert tg_saved.api_identity is None
    assert api_saved.telegram_user_id is None
    assert repository.get_user_scan_count(111) == 1
    assert repository.get_api_scan_count("api_1234567890abcdef") == 1
    assert repository.get_scan_by_id(api_saved.id, 111) is None
    assert repository.get_api_scan_by_id(tg_saved.id, "api_1234567890abcdef") is None


def test_v4_database_migrates_to_v5_preserving_m1_to_m8_data_and_enforces_constraints(
    tmp_path,
):
    import sqlite3
    from datetime import UTC, datetime

    from database.discovery_repository import DiscoveryRepository

    db_path = tmp_path / "m8_v4_legacy.sqlite3"
    database = Database(db_path)
    legacy_scan_id = str(uuid4())
    with database.connection() as connection:
        Database._migrate_to_version_1(connection)
        Database._migrate_to_version_2(connection)
        Database._migrate_to_version_3(connection)
        Database._migrate_to_version_4(connection)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 4
        with connection:
            connection.execute(
                """
                INSERT INTO scans (
                    id, telegram_user_id, api_identity, target, target_type,
                    risk_score, risk_category, confidence, provider_results,
                    scan_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    legacy_scan_id,
                    None,
                    "api_v4_owner",
                    "example.com",
                    "DOMAIN",
                    10,
                    "LOW",
                    "LOW",
                    "[]",
                    "completed",
                    "2026-12-17T08:00:00+00:00",
                ),
            )
            connection.execute(
                """
                INSERT INTO provider_cache (
                    provider_name, target_type, normalized_target,
                    response_payload, cached_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "virustotal",
                    "domain",
                    "example.com",
                    '{"provider_name":"VirusTotal"}',
                    "2026-12-17T08:00:00+00:00",
                    "2026-12-18T08:00:00+00:00",
                ),
            )
            connection.execute(
                """
                INSERT INTO intel_cache (
                    provider_name, target_type, normalized_target,
                    response_payload, cached_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "rdap",
                    "domain",
                    "example.com",
                    '{"status":"SUCCESS"}',
                    "2026-12-17T08:00:00+00:00",
                    "2026-12-18T08:00:00+00:00",
                ),
            )
            connection.execute(
                """
                INSERT INTO domain_intel_reports (
                    scan_id, normalized_target, intel_payload, created_at
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    legacy_scan_id,
                    "example.com",
                    '{"scan_id":"' + legacy_scan_id + '"}',
                    "2026-12-17T08:00:00+00:00",
                ),
            )

    database.initialize()
    scan_repo = ScanRepository(database)
    discovery_repo = DiscoveryRepository(database)

    with database.connection() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 11
        assert scan_repo.get_api_scan_by_id(legacy_scan_id, "api_v4_owner") is not None
        assert (
            connection.execute("SELECT COUNT(*) FROM provider_cache").fetchone()[0]
            == 1
        )
        assert (
            connection.execute("SELECT COUNT(*) FROM intel_cache").fetchone()[0] == 1
        )
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM domain_intel_reports"
            ).fetchone()[0]
            == 1
        )

    # Verify duplicate asset suppression & CASCADE delete & owner XOR check
    now = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    did = str(uuid4())
    discovery_repo.save_discovery_scan(
        discovery_id=did,
        telegram_user_id=None,
        api_identity="api_v4_owner",
        submitted_target="example.com",
        root_domain="example.com",
        discovery_status="completed",
        subdomain_count=1,
        url_count=0,
        endpoint_count=0,
        report_payload={"discovery_id": did},
        assets=[
            {
                "asset_type": "subdomain",
                "value": "api.example.com",
                "source": "crt.sh",
                "confidence": "MEDIUM",
            },
            {
                "asset_type": "subdomain",
                "value": "api.example.com",
                "source": "dns",
                "confidence": "HIGH",
            },
        ],
        created_at=now,
    )
    items, total = discovery_repo.list_api_discovery_assets(did, "api_v4_owner")
    assert total == 1
    assert len(items) == 1

    with database.connection() as connection:
        with pytest.raises(sqlite3.IntegrityError), connection:
            connection.execute(
                """
                INSERT INTO discovery_scans (
                    id, telegram_user_id, api_identity, submitted_target,
                    root_domain, discovery_status, subdomain_count,
                    url_count, endpoint_count, report_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, '{}', ?)
                """,
                (
                    str(uuid4()),
                    123,
                    "api_both_forbidden",
                    "example.com",
                    "example.com",
                    "completed",
                    now.isoformat(),
                ),
            )
        with connection:
            connection.execute("DELETE FROM discovery_scans WHERE id = ?", (did,))
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM discovery_assets WHERE discovery_id = ?",
                (did,),
            ).fetchone()[0]
            == 0
        )


def test_v5_to_v6_migration_preserves_existing_data_and_isolates_vuln_owners(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "v5_upgrade.sqlite3"
    database = Database(db_path)
    existing_scan_id = str(uuid4())
    existing_disc_id = str(uuid4())
    with database.connection() as connection:
        Database._migrate_to_version_1(connection)
        Database._migrate_to_version_2(connection)
        Database._migrate_to_version_3(connection)
        Database._migrate_to_version_4(connection)
        Database._migrate_to_version_5(connection)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 5
        with connection:
            connection.execute(
                """
                INSERT INTO scans (
                    id, telegram_user_id, api_identity, target, target_type,
                    risk_score, risk_category, confidence, provider_results,
                    scan_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    existing_scan_id,
                    None,
                    "legacy_api",
                    "example.com",
                    "DOMAIN",
                    0,
                    "LOW",
                    "HIGH",
                    "[]",
                    "completed",
                    "2026-12-17T00:00:00+00:00",
                ),
            )
            connection.execute(
                """
                INSERT INTO discovery_scans (
                    id, telegram_user_id, api_identity, submitted_target,
                    root_domain, discovery_status, subdomain_count,
                    url_count, endpoint_count, report_json, created_at
                ) VALUES (?, NULL, 'legacy_api', 'example.com', 'example.com', 'completed', 0, 0, 0, '{}', '2026-12-17T00:00:00+00:00')
                """,
                (existing_disc_id,),
            )

    database.initialize()
    vuln_repo = VulnerabilityRepository(database)

    with database.connection() as check_conn:
        version = check_conn.execute("PRAGMA user_version").fetchone()[0]
        assert version == 11
        legacy_row = check_conn.execute(
            "SELECT target FROM scans WHERE id = ?",
            (existing_scan_id,),
        ).fetchone()
        assert legacy_row["target"] == "example.com"
        legacy_disc = check_conn.execute(
            "SELECT root_domain FROM discovery_scans WHERE id = ?",
            (existing_disc_id,),
        ).fetchone()
        assert legacy_disc["root_domain"] == "example.com"

    # Also verify integrity check helper for malformed v6 row fails
    now = datetime(2026, 12, 17, 13, 0, tzinfo=UTC)
    aid = str(uuid4())
    vuln_repo.save_assessment(
        assessment_id=aid,
        telegram_user_id=None,
        api_identity="api_v6_owner",
        target="example.com",
        assessment_status="completed",
        finding_count=1,
        kev_count=1,
        highest_priority=90,
        report_payload={"assessment_id": aid},
        findings=[
            {
                "cve_id": "CVE-2024-7347",
                "asset_identifier": "example.com",
                "vendor": "f5",
                "product": "nginx",
                "detected_version": "1.25.2",
                "match_confidence": "confirmed_version_match",
                "cvss_score": 7.5,
                "cvss_severity": "HIGH",
                "epss_score": 0.61,
                "kev_listed": True,
                "delta_priority_score": 90,
                "delta_priority_level": "CRITICAL",
                "payload": {"cve": {"cve_id": "CVE-2024-7347"}},
            }
        ],
        created_at=now,
    )
    assert vuln_repo.get_api_assessment_report(aid, "api_v6_owner") == {"assessment_id": aid}
    assert vuln_repo.get_api_assessment_report(aid, "other_api") is None
    with pytest.raises(DatabaseError), database.connection() as conn:
        conn.execute(
            """
            INSERT INTO vulnerability_assessments (
                id, telegram_user_id, api_identity, target,
                assessment_status, finding_count, kev_count,
                highest_priority, report_json, created_at
            ) VALUES (?, 999, 'both_forbidden', 'example.com', 'completed', 0, 0, NULL, '{}', ?)
            """,
            (str(uuid4()), now.isoformat()),
        )


def test_v6_to_v7_migration_preserves_data_and_isolates_repo_owners(
    tmp_path: Path,
) -> None:
    from database.repo_scanner_repository import RepoScannerRepository

    db_path = tmp_path / "v6_upgrade.sqlite3"
    database = Database(db_path)
    legacy_cve_id = "CVE-2024-7347"
    with database.connection() as connection:
        Database._migrate_to_version_1(connection)
        Database._migrate_to_version_2(connection)
        Database._migrate_to_version_3(connection)
        Database._migrate_to_version_4(connection)
        Database._migrate_to_version_5(connection)
        Database._migrate_to_version_6(connection)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
        with connection:
            connection.execute(
                """
                INSERT INTO cve_records (
                    cve_id, cvss_score, cvss_severity, epss_score, kev_listed,
                    record_json, updated_at
                ) VALUES (?, 7.5, 'HIGH', 0.61, 1, '{"cve_id":"CVE-2024-7347"}', '2026-12-17T00:00:00+00:00')
                """,
                (legacy_cve_id,),
            )

    database.initialize()
    repo_store = RepoScannerRepository(database)

    with database.connection() as check_conn:
        assert check_conn.execute("PRAGMA user_version").fetchone()[0] == 11
        assert (
            check_conn.execute(
                "SELECT cvss_severity FROM cve_records WHERE cve_id = ?",
                (legacy_cve_id,),
            ).fetchone()["cvss_severity"]
            == "HIGH"
        )

    now = datetime(2026, 12, 17, 15, 0, tzinfo=UTC)
    sid = str(uuid4())
    repo_store.save_repo_scan(
        scan_id=sid,
        telegram_user_id=None,
        api_identity="api_v7_owner",
        submitted_target="acme/demo",
        owner="acme",
        repo_name="demo",
        full_name="acme/demo",
        scan_status="completed",
        risk_score=70,
        risk_category="HIGH",
        confidence="HIGH",
        finding_count=1,
        secret_count=0,
        dependency_count=1,
        files_analyzed=1,
        report_payload={"scan_id": sid},
        metadata_payload={
            "full_name": "acme/demo",
            "default_branch": "main",
            "visibility": "public",
            "file_count": 1,
            "source": "GitHub-API",
            "retrieved_at": now.isoformat(),
        },
        file_rows=[
            {
                "file_path": "app.py",
                "language": "python",
                "file_size": 100,
                "sha256": "a" * 64,
                "analyzed": True,
                "skip_reason": None,
                "reputation_status": "unknown",
            }
        ],
        finding_rows=[
            {
                "finding_category": "code",
                "rule_id": "CODE-EXEC-DYNAMIC",
                "title": "Dynamic code execution",
                "severity": "HIGH",
                "confidence": "MEDIUM",
                "file_path": "app.py",
                "line_number": 3,
                "masked_evidence": "eval(x)",
                "payload": {"rule_id": "CODE-EXEC-DYNAMIC"},
            }
        ],
        dependency_rows=[
            {
                "manifest_path": "requirements.txt",
                "ecosystem": "pypi",
                "package_name": "requests",
                "declared_version": "==2.32.3",
                "normalized_version": "2.32.3",
                "payload": {"package_name": "requests"},
            }
        ],
        created_at=now,
    )
    assert repo_store.get_api_repo_report(sid, "api_v7_owner") == {"scan_id": sid}
    assert repo_store.get_api_repo_report(sid, "other_api") is None
    with pytest.raises(DatabaseError), database.connection() as conn:
        conn.execute(
            """
            INSERT INTO repo_scans (
                id, telegram_user_id, api_identity, submitted_target, owner,
                repo_name, full_name, scan_status, risk_score, risk_category,
                confidence, finding_count, secret_count, dependency_count,
                files_analyzed, report_json, created_at
            ) VALUES (?, 123, 'both_forbidden', 'acme/demo', 'acme', 'demo', 'acme/demo', 'completed', 0, 'LOW', 'LOW', 0, 0, 0, 0, '{}', ?)
            """,
            (str(uuid4()), now.isoformat()),
        )
    with database.connection() as conn, conn:
        conn.execute("DELETE FROM repo_scans WHERE id = ?", (sid,))
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM repo_findings WHERE scan_id = ?", (sid,)
            ).fetchone()[0]
            == 0
        )


def test_v7_to_v8_migration_preserves_data_and_multi_version_deps(
    tmp_path: Path,
) -> None:
    from database.repo_scanner_repository import RepoScannerRepository

    db_path = tmp_path / "v7_upgrade.sqlite3"
    database = Database(db_path)
    legacy_sid = str(uuid4())
    now = datetime(2026, 12, 17, 16, 0, tzinfo=UTC)

    with database.connection() as connection:
        Database._migrate_to_version_1(connection)
        Database._migrate_to_version_2(connection)
        Database._migrate_to_version_3(connection)
        Database._migrate_to_version_4(connection)
        Database._migrate_to_version_5(connection)
        Database._migrate_to_version_6(connection)
        Database._migrate_to_version_7(connection)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
        with connection:
            connection.execute(
                """
                INSERT INTO repo_scans (
                    id, telegram_user_id, api_identity, submitted_target, owner,
                    repo_name, full_name, scan_status, risk_score, risk_category,
                    confidence, finding_count, secret_count, dependency_count,
                    files_analyzed, report_json, created_at
                ) VALUES (?, NULL, 'api_v7_legacy', 'acme/legacy', 'acme', 'legacy', 'acme/legacy', 'completed', 10, 'LOW', 'MEDIUM', 0, 0, 1, 1, '{"scan_id":"legacy"}', ?)
                """,
                (legacy_sid, now.isoformat()),
            )
            connection.execute(
                """
                INSERT INTO repo_dependencies (
                    scan_id, manifest_path, ecosystem, package_name,
                    declared_version, normalized_version, dep_json, created_at
                ) VALUES (?, 'requirements.txt', 'pypi', 'flask', NULL, NULL, '{"package_name":"flask","declared_version":null}', ?)
                """,
                (legacy_sid, now.isoformat()),
            )

    database.initialize()
    repo_store = RepoScannerRepository(database)

    with database.connection() as check_conn:
        assert check_conn.execute("PRAGMA user_version").fetchone()[0] == 11
        row = check_conn.execute(
            "SELECT declared_version FROM repo_dependencies WHERE scan_id = ?",
            (legacy_sid,),
        ).fetchone()
        assert row is not None and row["declared_version"] == ""

    assert repo_store.get_api_repo_report(legacy_sid, "api_v7_legacy") == {
        "scan_id": "legacy"
    }

    sid_multi = str(uuid4())
    repo_store.save_repo_scan(
        scan_id=sid_multi,
        telegram_user_id=None,
        api_identity="api_v8_owner",
        submitted_target="acme/multi",
        owner="acme",
        repo_name="multi",
        full_name="acme/multi",
        scan_status="completed",
        risk_score=10,
        risk_category="LOW",
        confidence="MEDIUM",
        finding_count=0,
        secret_count=2,
        dependency_count=2,
        files_analyzed=2,
        report_payload={"scan_id": sid_multi},
        metadata_payload={
            "full_name": "acme/multi",
            "default_branch": "main",
            "visibility": "public",
            "file_count": 2,
            "source": "GitHub-API",
            "retrieved_at": now.isoformat(),
        },
        file_rows=[],
        finding_rows=[
            {
                "finding_category": "secret",
                "rule_id": "SEC-AWS-ACCESS-KEY",
                "title": "AWS key",
                "severity": "HIGH",
                "confidence": "HIGH",
                "file_path": ".env",
                "line_number": 1,
                "masked_evidence": "AKIA...1111 (sha256:aaa)",
                "payload": {"rule_id": "SEC-AWS-ACCESS-KEY", "masked_evidence": "AKIA...1111"},
            },
            {
                "finding_category": "secret",
                "rule_id": "SEC-AWS-ACCESS-KEY",
                "title": "AWS key",
                "severity": "HIGH",
                "confidence": "HIGH",
                "file_path": ".env",
                "line_number": 1,
                "masked_evidence": "AKIA...2222 (sha256:bbb)",
                "payload": {"rule_id": "SEC-AWS-ACCESS-KEY", "masked_evidence": "AKIA...2222"},
            },
        ],
        dependency_rows=[
            {
                "manifest_path": "package-lock.json",
                "ecosystem": "npm",
                "package_name": "lodash",
                "declared_version": "4.17.20",
                "normalized_version": "4.17.20",
                "payload": {"package_name": "lodash", "declared_version": "4.17.20"},
            },
            {
                "manifest_path": "package-lock.json",
                "ecosystem": "npm",
                "package_name": "lodash",
                "declared_version": "4.17.21",
                "normalized_version": "4.17.21",
                "payload": {"package_name": "lodash", "declared_version": "4.17.21"},
            },
            {
                "manifest_path": "package-lock.json",
                "ecosystem": "npm",
                "package_name": "lodash",
                "declared_version": "4.17.21",
                "normalized_version": "4.17.21",
                "payload": {"package_name": "lodash", "declared_version": "4.17.21"},
            },
        ],
        created_at=now,
    )
    deps, total = repo_store.list_api_repo_dependencies(sid_multi, "api_v8_owner") or ([], 0)
    assert total == 2
    assert [d["declared_version"] for d in deps] == ["4.17.20", "4.17.21"]
    _findings, f_total = repo_store.list_api_repo_findings(sid_multi, "api_v8_owner") or ([], 0)
    assert f_total == 2


def test_v8_to_v9_migration_preserves_data_and_m12_isolation(
    tmp_path: Path,
) -> None:
    from database.dependency_repository import DependencyRepository

    db_path = tmp_path / "v8_upgrade.sqlite3"
    database = Database(db_path)
    legacy_sid = str(uuid4())
    now = datetime(2026, 12, 17, 18, 0, tzinfo=UTC)

    with database.connection() as connection:
        Database._migrate_to_version_1(connection)
        Database._migrate_to_version_2(connection)
        Database._migrate_to_version_3(connection)
        Database._migrate_to_version_4(connection)
        Database._migrate_to_version_5(connection)
        Database._migrate_to_version_6(connection)
        Database._migrate_to_version_7(connection)
        Database._migrate_to_version_8(connection)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 8
        with connection:
            connection.execute(
                """
                INSERT INTO repo_scans (
                    id, telegram_user_id, api_identity, submitted_target, owner,
                    repo_name, full_name, scan_status, risk_score, risk_category,
                    confidence, finding_count, secret_count, dependency_count,
                    files_analyzed, report_json, created_at
                ) VALUES (?, NULL, 'api_v8_legacy', 'acme/legacy', 'acme', 'legacy', 'acme/legacy', 'completed', 12, 'LOW', 'MEDIUM', 0, 0, 2, 1, '{"scan_id":"legacy_v8"}', ?)
                """,
                (legacy_sid, now.isoformat()),
            )
            connection.execute(
                """
                INSERT INTO repo_dependencies (
                    scan_id, manifest_path, ecosystem, package_name,
                    declared_version, normalized_version, dep_json, created_at
                ) VALUES (?, 'package-lock.json', 'npm', 'lodash', '4.17.20', '4.17.20', '{"package_name":"lodash","declared_version":"4.17.20"}', ?)
                """,
                (legacy_sid, now.isoformat()),
            )
            connection.execute(
                """
                INSERT INTO repo_dependencies (
                    scan_id, manifest_path, ecosystem, package_name,
                    declared_version, normalized_version, dep_json, created_at
                ) VALUES (?, 'package-lock.json', 'npm', 'lodash', '4.17.21', '4.17.21', '{"package_name":"lodash","declared_version":"4.17.21"}', ?)
                """,
                (legacy_sid, now.isoformat()),
            )

    database.initialize()
    dep_repo = DependencyRepository(database)

    with database.connection() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 11
        dep_cnt = conn.execute(
            "SELECT COUNT(*) FROM repo_dependencies WHERE scan_id = ?",
            (legacy_sid,),
        ).fetchone()[0]
        assert dep_cnt == 2

    m12_sid = str(uuid4())
    dep_repo.save_dependency_scan(
        scan_id=m12_sid,
        telegram_user_id=None,
        api_identity="api_v9_owner",
        submitted_target="acme/webapp",
        full_name="acme/webapp",
        scan_status="completed",
        overall_risk_score=78,
        overall_risk_category="HIGH",
        dependency_risk_score=78,
        secret_exposure_score=40,
        supply_chain_score=25,
        direct_count=1,
        transitive_count=1,
        vulnerable_count=1,
        secret_count=1,
        supply_chain_count=1,
        report_payload={"scan_id": m12_sid},
        risk_breakdown_payload={"overall_risk_score": 78},
        node_rows=[
            {
                "node_id": "npm:lodash:4.17.20:package-lock.json",
                "ecosystem": "npm",
                "package_name": "lodash",
                "normalized_name": "lodash",
                "declared_version": "4.17.20",
                "resolved_version": "4.17.20",
                "classification": "transitive",
                "scope": "production",
                "source_manifest": "package-lock.json",
                "resolution_status": "resolved",
                "payload": {"package_name": "lodash", "resolved_version": "4.17.20"},
            },
            {
                "node_id": "npm:lodash:4.17.21:package-lock.json",
                "ecosystem": "npm",
                "package_name": "lodash",
                "normalized_name": "lodash",
                "declared_version": "4.17.21",
                "resolved_version": "4.17.21",
                "classification": "direct",
                "scope": "production",
                "source_manifest": "package-lock.json",
                "resolution_status": "resolved",
                "payload": {"package_name": "lodash", "resolved_version": "4.17.21"},
            },
        ],
        edge_rows=[
            {
                "parent_node_id": "npm:lodash:4.17.21:package-lock.json",
                "child_node_id": "npm:lodash:4.17.20:package-lock.json",
                "depth": 2,
                "source_manifest": "package-lock.json",
                "payload": {"depth": 2},
            }
        ],
        vuln_rows=[],
        package_metadata_rows=[],
        secret_rows=[
            {
                "secret_type": "aws_access_key",
                "provider": "AWS",
                "rule_id": "SEC-AWS-ACCESS-KEY",
                "file_path": ".env",
                "line_number": 1,
                "confidence": "HIGH",
                "hmac_fingerprint": "deadbeef12345678",
                "masked_evidence": "AKIA****ABCD",
                "duplicate_status": "unique",
                "payload": {"secret_type": "aws_access_key"},
            }
        ],
        supply_chain_rows=[],
        created_at=now,
    )
    assert dep_repo.get_api_report(m12_sid, "api_v9_owner") == {"scan_id": m12_sid}
    assert dep_repo.get_api_report(m12_sid, "other_tenant") is None
    assert dep_repo.get_user_report(m12_sid, 12345) is None
    graph = dep_repo.get_api_graph(m12_sid, "api_v9_owner")
    assert graph is not None and len(graph[0]) == 2 and len(graph[1]) == 1

    # Owner XOR constraint enforcement
    with pytest.raises(DatabaseError), database.connection() as conn:
        conn.execute(
            """
            INSERT INTO dependency_scans (
                id, telegram_user_id, api_identity, submitted_target, full_name,
                scan_status, overall_risk_score, overall_risk_category,
                dependency_risk_score, secret_exposure_score, supply_chain_score,
                direct_count, transitive_count, vulnerable_count,
                secret_count, supply_chain_count, report_json, created_at
            ) VALUES (?, 999, 'both_forbidden', 'acme/x', 'acme/x', 'completed', 0, 'LOW', 0, 0, 0, 0, 0, 0, 0, 0, '{}', ?)
            """,
            (str(uuid4()), now.isoformat()),
        )

    # Cascade delete check
    with database.connection() as conn, conn:
        conn.execute("DELETE FROM dependency_scans WHERE id = ?", (m12_sid,))
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM dependency_nodes WHERE scan_id = ?",
                (m12_sid,),
            ).fetchone()[0]
            == 0
        )


def test_v9_to_v10_migration_preserves_data_and_m13_isolation(
    tmp_path: Path,
) -> None:
    from database.dependency_repository import DependencyRepository
    from database.investigation_repository import InvestigationRepository

    db_path = tmp_path / "v9_upgrade.sqlite3"
    database = Database(db_path)
    legacy_dep_sid = str(uuid4())
    now = datetime(2026, 12, 18, 1, 0, tzinfo=UTC)

    with database.connection() as conn:
        Database._migrate_to_version_1(conn)
        Database._migrate_to_version_2(conn)
        Database._migrate_to_version_3(conn)
        Database._migrate_to_version_4(conn)
        Database._migrate_to_version_5(conn)
        Database._migrate_to_version_6(conn)
        Database._migrate_to_version_7(conn)
        Database._migrate_to_version_8(conn)
        Database._migrate_to_version_9(conn)
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 9

    dep_repo = DependencyRepository(database)
    dep_repo.save_dependency_scan(
        scan_id=legacy_dep_sid,
        telegram_user_id=None,
        api_identity="api_v9_keep",
        submitted_target="acme/keep",
        full_name="acme/keep",
        scan_status="completed",
        overall_risk_score=20,
        overall_risk_category="LOW",
        dependency_risk_score=20,
        secret_exposure_score=0,
        supply_chain_score=0,
        direct_count=1,
        transitive_count=0,
        vulnerable_count=0,
        secret_count=0,
        supply_chain_count=0,
        report_payload={"scan_id": legacy_dep_sid},
        risk_breakdown_payload={"overall_risk_score": 20},
        node_rows=[],
        edge_rows=[],
        vuln_rows=[],
        package_metadata_rows=[],
        secret_rows=[],
        supply_chain_rows=[],
        created_at=now,
    )

    # Upgrade v9 -> v10
    database.initialize()
    inv_repo = InvestigationRepository(database)

    with database.connection() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 11
        assert (
            conn.execute(
                "SELECT full_name FROM dependency_scans WHERE id = ?",
                (legacy_dep_sid,),
            ).fetchone()["full_name"]
            == "acme/keep"
        )

    inv_id = str(uuid4())
    inv = inv_repo.create_investigation(
        investigation_id=inv_id,
        telegram_user_id=None,
        api_identity="api_v10_owner",
        owner_label="api:api_v10_owner",
        title="Migration V10 Investigation",
        created_at=now,
    )
    assert inv.investigation_id == inv_id
    assert inv_repo.get_investigation(inv_id, tenant_scope="api:api_v10_owner") is not None
    assert inv_repo.get_investigation(inv_id, tenant_scope="api:other_tenant") is None
    assert inv_repo.get_investigation(inv_id, tenant_scope="tg:12345") is None

    # Owner XOR constraint enforcement on investigations table
    with pytest.raises(DatabaseError), database.connection() as conn:
        conn.execute(
            """
            INSERT INTO investigations (
                id, tenant_scope, telegram_user_id, api_identity, owner_label,
                title, description, status, priority, created_at, updated_at
            ) VALUES (?, 'api:bad', 123, 'bad', 'bad', 'bad', '', 'OPEN', 'LOW', ?, ?)
            """,
            (str(uuid4()), now.isoformat(), now.isoformat()),
        )

    # Cascade delete check
    assert inv_repo.delete_or_archive_investigation(inv_id, tenant_scope="api:api_v10_owner") is True
    assert inv_repo.get_investigation(inv_id, tenant_scope="api:api_v10_owner") is None


def test_v10_to_v11_migration_preserves_data_and_m14_isolation(
    tmp_path: Path,
) -> None:
    from core.monitoring.models import MonitoredAsset
    from database.investigation_repository import InvestigationRepository
    from database.monitoring_repository import (
        DuplicateMonitoredAssetError,
        MonitoringRepository,
    )

    db_path = tmp_path / "v10_upgrade.sqlite3"
    database = Database(db_path)
    legacy_inv_id = str(uuid4())
    now = datetime(2026, 12, 18, 3, 0, tzinfo=UTC)

    with database.connection() as conn:
        Database._migrate_to_version_1(conn)
        Database._migrate_to_version_2(conn)
        Database._migrate_to_version_3(conn)
        Database._migrate_to_version_4(conn)
        Database._migrate_to_version_5(conn)
        Database._migrate_to_version_6(conn)
        Database._migrate_to_version_7(conn)
        Database._migrate_to_version_8(conn)
        Database._migrate_to_version_9(conn)
        Database._migrate_to_version_10(conn)
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 10

    inv_repo = InvestigationRepository(database)
    inv_repo.create_investigation(
        investigation_id=legacy_inv_id,
        telegram_user_id=None,
        api_identity="api_v10_keep",
        owner_label="api:api_v10_keep",
        title="Preserve M13 Case Across v11 Upgrade",
        created_at=now,
    )

    # Upgrade v10 -> v11
    database.initialize()
    mon_repo = MonitoringRepository(database)
    mon_repo.seed_builtins(now=now)

    with database.connection() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 11
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert {
            "monitored_assets",
            "monitoring_profiles",
            "monitoring_jobs",
            "monitoring_executions",
            "monitoring_baselines",
            "asset_observations",
            "asset_changes",
            "threat_hunting_rules",
            "threat_detections",
            "monitoring_alerts",
            "alert_delivery_history",
            "monitoring_state",
        } <= tables
        assert (
            conn.execute(
                "SELECT title FROM investigations WHERE id = ?",
                (legacy_inv_id,),
            ).fetchone()["title"]
            == "Preserve M13 Case Across v11 Upgrade"
        )

    asset = MonitoredAsset(
        asset_id=f"ast-{uuid4().hex[:12]}",
        tenant_scope="api:api_v10_keep",
        owner_label="api:api_v10_keep",
        asset_type="domain",
        normalized_identifier="example.org",
        display_name="example.org",
        profile_id="builtin:standard",
        interval_hours=12,
        created_at=now,
        updated_at=now,
    )
    mon_repo.create_asset(asset=asset, telegram_user_id=None, api_identity="api_v10_keep")
    assert mon_repo.get_asset(asset.asset_id, tenant_scope="api:api_v10_keep") is not None
    assert mon_repo.get_asset(asset.asset_id, tenant_scope="api:other_tenant") is None
    assert mon_repo.get_asset(asset.asset_id, tenant_scope="tg:12345") is None

    # Duplicate normalized asset blocked within same tenant, permitted in other tenant
    with pytest.raises(DuplicateMonitoredAssetError):
        mon_repo.create_asset(
            asset=asset.model_copy(update={"asset_id": f"ast-{uuid4().hex[:12]}"}),
            telegram_user_id=None,
            api_identity="api_v10_keep",
        )

    # XOR ownership constraint check on monitored_assets
    with pytest.raises(DatabaseError), database.connection() as conn:
        conn.execute(
            """
            INSERT INTO monitored_assets (
                id, tenant_scope, telegram_user_id, api_identity, owner_label,
                asset_type, normalized_identifier, display_name, profile_id,
                created_at, updated_at
            ) VALUES (?, 'api:bad', 100, 'bad', 'bad', 'domain', 'bad.com', 'bad.com', 'builtin:basic', ?, ?)
            """,
            (str(uuid4()), now.isoformat(), now.isoformat()),
        )

    # Cascade deletion check
    assert mon_repo.delete_asset(asset.asset_id, tenant_scope="api:api_v10_keep") is True
    assert mon_repo.get_asset(asset.asset_id, tenant_scope="api:api_v10_keep") is None

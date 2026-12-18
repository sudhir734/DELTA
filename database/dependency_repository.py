from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from database.connection import Database

logger = logging.getLogger(__name__)


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _tenant_scope(
    *, telegram_user_id: int | None, api_identity: str | None
) -> str | None:
    if telegram_user_id is not None and api_identity is None:
        return f"tg:{telegram_user_id}"
    if api_identity is not None and telegram_user_id is None:
        return f"api:{api_identity}"
    return None


class DependencyRepository:
    """Tenant-isolated SQLite repository for M12 dependency, secret, and supply-chain intelligence."""

    def __init__(self, database: Database) -> None:
        self._database = database

    @staticmethod
    def _decode_json(row: Any, field: str) -> dict[str, Any] | None:
        if row is None:
            return None
        try:
            loaded = json.loads(row[field])
        except (KeyError, TypeError, ValueError):
            return None
        return loaded if isinstance(loaded, dict) else None

    def get_cached_registry_metadata(
        self,
        ecosystem: str,
        normalized_name: str,
        *,
        now: datetime,
    ) -> dict[str, Any] | None:
        now_utc = _utc(now)
        with self._database.connection() as conn:
            row = conn.execute(
                """
                SELECT payload_json, expires_at
                FROM package_registry_cache
                WHERE ecosystem = ? AND normalized_name = ?
                """,
                (ecosystem.lower(), normalized_name.lower()),
            ).fetchone()
        if row is None:
            return None
        try:
            expires = datetime.fromisoformat(str(row["expires_at"]))
        except ValueError:
            return None
        if _utc(expires) <= now_utc:
            return None
        return self._decode_json(row, "payload_json")

    def set_cached_registry_metadata(
        self,
        ecosystem: str,
        normalized_name: str,
        payload: dict[str, Any],
        *,
        cached_at: datetime,
        expires_at: datetime,
    ) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO package_registry_cache (
                    ecosystem, normalized_name, payload_json, cached_at, expires_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ecosystem, normalized_name) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    cached_at = excluded.cached_at,
                    expires_at = excluded.expires_at
                """,
                (
                    ecosystem.lower(),
                    normalized_name.lower(),
                    encoded,
                    _utc(cached_at).isoformat(),
                    _utc(expires_at).isoformat(),
                ),
            )

    def lookup_prior_secret_fingerprints(
        self,
        *,
        telegram_user_id: int | None,
        api_identity: str | None,
        hmac_fingerprints: Sequence[str],
    ) -> dict[str, datetime]:
        """Return prior first_seen_at timestamps strictly scoped to the requesting tenant."""
        scope = _tenant_scope(
            telegram_user_id=telegram_user_id, api_identity=api_identity
        )
        unique_fps = sorted({fp for fp in hmac_fingerprints if fp})
        if scope is None or not unique_fps:
            return {}
        placeholders = ",".join("?" for _ in unique_fps)
        with self._database.connection() as conn:
            rows = conn.execute(
                f"""
                SELECT hmac_fingerprint, first_seen_at
                FROM secret_fingerprints
                WHERE tenant_scope = ? AND hmac_fingerprint IN ({placeholders})
                """,
                (scope, *unique_fps),
            ).fetchall()
        out: dict[str, datetime] = {}
        for row in rows:
            try:
                out[str(row["hmac_fingerprint"])] = _utc(
                    datetime.fromisoformat(str(row["first_seen_at"]))
                )
            except ValueError:
                continue
        return out

    def save_dependency_scan(
        self,
        *,
        scan_id: str,
        telegram_user_id: int | None,
        api_identity: str | None,
        submitted_target: str,
        full_name: str,
        scan_status: str,
        overall_risk_score: int | None,
        overall_risk_category: str,
        dependency_risk_score: int,
        secret_exposure_score: int,
        supply_chain_score: int,
        direct_count: int,
        transitive_count: int,
        vulnerable_count: int,
        secret_count: int,
        supply_chain_count: int,
        report_payload: dict[str, Any],
        risk_breakdown_payload: dict[str, Any],
        node_rows: Sequence[dict[str, Any]],
        edge_rows: Sequence[dict[str, Any]],
        vuln_rows: Sequence[dict[str, Any]],
        package_metadata_rows: Sequence[dict[str, Any]],
        secret_rows: Sequence[dict[str, Any]],
        supply_chain_rows: Sequence[dict[str, Any]],
        created_at: datetime,
    ) -> None:
        created_iso = _utc(created_at).isoformat()
        scope = _tenant_scope(
            telegram_user_id=telegram_user_id, api_identity=api_identity
        )
        if scope is None:
            raise ValueError(
                "Exactly one of telegram_user_id or api_identity must be provided."
            )

        encoded_report = json.dumps(
            report_payload, ensure_ascii=False, separators=(",", ":")
        )
        encoded_breakdown = json.dumps(
            risk_breakdown_payload, ensure_ascii=False, separators=(",", ":")
        )

        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO dependency_scans (
                    id, telegram_user_id, api_identity, submitted_target, full_name,
                    scan_status, overall_risk_score, overall_risk_category,
                    dependency_risk_score, secret_exposure_score, supply_chain_score,
                    direct_count, transitive_count, vulnerable_count,
                    secret_count, supply_chain_count, report_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    telegram_user_id,
                    api_identity,
                    submitted_target[:2048],
                    full_name[:256],
                    scan_status,
                    overall_risk_score,
                    overall_risk_category,
                    dependency_risk_score,
                    secret_exposure_score,
                    supply_chain_score,
                    direct_count,
                    transitive_count,
                    vulnerable_count,
                    secret_count,
                    supply_chain_count,
                    encoded_report,
                    created_iso,
                ),
            )

            conn.execute(
                """
                INSERT INTO dependency_risk_assessments (
                    scan_id, overall_risk_score, overall_risk_category,
                    dependency_risk_score, secret_exposure_score, supply_chain_score,
                    breakdown_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    overall_risk_score,
                    overall_risk_category,
                    dependency_risk_score,
                    secret_exposure_score,
                    supply_chain_score,
                    encoded_breakdown,
                    created_iso,
                ),
            )

            if node_rows:
                conn.executemany(
                    """
                    INSERT INTO dependency_nodes (
                        scan_id, node_id, ecosystem, package_name, normalized_name,
                        declared_version, resolved_version, classification, scope,
                        source_manifest, resolution_status, node_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            scan_id,
                            str(item["node_id"])[:512],
                            str(item["ecosystem"])[:64],
                            str(item["package_name"])[:256],
                            str(item["normalized_name"])[:256],
                            str(item.get("declared_version") or "")[:64],
                            str(item.get("resolved_version") or "")[:64],
                            str(item["classification"]),
                            str(item["scope"]),
                            str(item["source_manifest"])[:1024],
                            str(item["resolution_status"]),
                            json.dumps(
                                item["payload"], ensure_ascii=False, separators=(",", ":")
                            ),
                            created_iso,
                        )
                        for item in node_rows
                    ],
                )

            if edge_rows:
                conn.executemany(
                    """
                    INSERT INTO dependency_edges (
                        scan_id, parent_node_id, child_node_id, depth,
                        source_manifest, edge_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            scan_id,
                            str(edge["parent_node_id"])[:512],
                            str(edge["child_node_id"])[:512],
                            int(edge["depth"]),
                            str(edge["source_manifest"])[:1024],
                            json.dumps(
                                edge["payload"], ensure_ascii=False, separators=(",", ":")
                            ),
                            created_iso,
                        )
                        for edge in edge_rows
                    ],
                )

            if vuln_rows:
                conn.executemany(
                    """
                    INSERT INTO dependency_vulnerabilities (
                        scan_id, node_id, cve_id, ecosystem, package_name,
                        resolved_version, match_confidence, kev_listed,
                        delta_priority_score, vuln_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            scan_id,
                            str(v["node_id"])[:512],
                            str(v["cve_id"])[:64],
                            str(v["ecosystem"])[:64],
                            str(v["package_name"])[:256],
                            str(v.get("resolved_version") or "")[:64],
                            str(v["match_confidence"]),
                            1 if v.get("kev_listed") else 0,
                            int(v["delta_priority_score"]),
                            json.dumps(
                                v["payload"], ensure_ascii=False, separators=(",", ":")
                            ),
                            created_iso,
                        )
                        for v in vuln_rows
                    ],
                )

            if package_metadata_rows:
                conn.executemany(
                    """
                    INSERT INTO package_metadata (
                        scan_id, ecosystem, normalized_name, latest_version,
                        deprecated, source_registry, metadata_json, retrieved_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            scan_id,
                            str(meta["ecosystem"])[:64],
                            str(meta["normalized_name"])[:256],
                            meta.get("latest_version"),
                            1 if meta.get("deprecated") else 0,
                            str(meta["source_registry"])[:128],
                            json.dumps(
                                meta["payload"], ensure_ascii=False, separators=(",", ":")
                            ),
                            str(meta.get("retrieved_at") or created_iso),
                        )
                        for meta in package_metadata_rows
                    ],
                )

            if secret_rows:
                conn.executemany(
                    """
                    INSERT INTO secret_intelligence (
                        scan_id, secret_type, provider, rule_id, file_path,
                        line_number, confidence, hmac_fingerprint, masked_evidence,
                        duplicate_status, secret_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            scan_id,
                            str(sec["secret_type"])[:64],
                            str(sec["provider"])[:64],
                            str(sec["rule_id"])[:128],
                            str(sec["file_path"])[:1024],
                            sec.get("line_number"),
                            str(sec["confidence"]),
                            str(sec["hmac_fingerprint"])[:128],
                            str(sec["masked_evidence"])[:512],
                            str(sec["duplicate_status"]),
                            json.dumps(
                                sec["payload"], ensure_ascii=False, separators=(",", ":")
                            ),
                            created_iso,
                        )
                        for sec in secret_rows
                    ],
                )

                fp_counts: dict[str, tuple[str, int]] = {}
                for sec in secret_rows:
                    fp = str(sec["hmac_fingerprint"])[:128]
                    stype = str(sec["secret_type"])[:64]
                    prev_stype, prev_cnt = fp_counts.get(fp, (stype, 0))
                    fp_counts[fp] = (prev_stype, prev_cnt + 1)

                conn.executemany(
                    """
                    INSERT INTO secret_fingerprints (
                        tenant_scope, hmac_fingerprint, secret_type,
                        first_seen_at, last_seen_at, occurrence_count, last_scan_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_scope, hmac_fingerprint) DO UPDATE SET
                        last_seen_at = excluded.last_seen_at,
                        occurrence_count = secret_fingerprints.occurrence_count + excluded.occurrence_count,
                        last_scan_id = excluded.last_scan_id
                    """,
                    [
                        (scope, fp, stype, created_iso, created_iso, cnt, scan_id)
                        for fp, (stype, cnt) in fp_counts.items()
                    ],
                )

            if supply_chain_rows:
                conn.executemany(
                    """
                    INSERT INTO supply_chain_findings (
                        scan_id, finding_id, indicator_type, package_name,
                        ecosystem, severity, confidence, finding_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            scan_id,
                            str(sc["finding_id"])[:128],
                            str(sc["indicator_type"])[:64],
                            str(sc.get("package_name") or "")[:256],
                            str(sc.get("ecosystem") or "")[:64],
                            str(sc["severity"]),
                            str(sc["confidence"]),
                            json.dumps(
                                sc["payload"], ensure_ascii=False, separators=(",", ":")
                            ),
                            created_iso,
                        )
                        for sc in supply_chain_rows
                    ],
                )

    def get_api_report(self, scan_id: str, api_identity: str) -> dict[str, Any] | None:
        with self._database.connection() as conn:
            row = conn.execute(
                "SELECT report_json FROM dependency_scans WHERE id = ? AND api_identity = ?",
                (scan_id, api_identity),
            ).fetchone()
        return self._decode_json(row, "report_json")

    def get_user_report(
        self, scan_id: str, telegram_user_id: int
    ) -> dict[str, Any] | None:
        with self._database.connection() as conn:
            row = conn.execute(
                "SELECT report_json FROM dependency_scans WHERE id = ? AND telegram_user_id = ?",
                (scan_id, telegram_user_id),
            ).fetchone()
        return self._decode_json(row, "report_json")

    def list_api_scans(
        self,
        api_identity: str,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)
        with self._database.connection() as conn:
            total = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM dependency_scans WHERE api_identity = ?",
                    (api_identity,),
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                """
                SELECT id, submitted_target, full_name, scan_status,
                       overall_risk_score, overall_risk_category,
                       dependency_risk_score, secret_exposure_score, supply_chain_score,
                       direct_count, transitive_count, vulnerable_count,
                       secret_count, supply_chain_count, created_at
                FROM dependency_scans
                WHERE api_identity = ?
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (api_identity, bounded_limit, bounded_offset),
            ).fetchall()
        items = [dict(r) for r in rows]
        return items, total

    def get_api_graph(
        self, scan_id: str, api_identity: str
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]] | None:
        with self._database.connection() as conn:
            owns = conn.execute(
                "SELECT 1 FROM dependency_scans WHERE id = ? AND api_identity = ?",
                (scan_id, api_identity),
            ).fetchone()
            if owns is None:
                return None
            node_rows = conn.execute(
                "SELECT node_json FROM dependency_nodes WHERE scan_id = ? ORDER BY id ASC",
                (scan_id,),
            ).fetchall()
            edge_rows = conn.execute(
                "SELECT edge_json FROM dependency_edges WHERE scan_id = ? ORDER BY depth ASC, id ASC",
                (scan_id,),
            ).fetchall()
        nodes = [
            d for r in node_rows if (d := self._decode_json(r, "node_json")) is not None
        ]
        edges = [
            d for r in edge_rows if (d := self._decode_json(r, "edge_json")) is not None
        ]
        return nodes, edges

    def list_api_vulnerabilities(
        self,
        scan_id: str,
        api_identity: str,
        *,
        kev_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int] | None:
        with self._database.connection() as conn:
            owns = conn.execute(
                "SELECT 1 FROM dependency_scans WHERE id = ? AND api_identity = ?",
                (scan_id, api_identity),
            ).fetchone()
            if owns is None:
                return None
            clauses = ["scan_id = ?"]
            params: list[Any] = [scan_id]
            if kev_only:
                clauses.append("kev_listed = 1")
            where_sql = " AND ".join(clauses)
            bounded_limit = max(1, min(limit, 200))
            bounded_offset = max(0, offset)
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM dependency_vulnerabilities WHERE {where_sql}",
                    tuple(params),
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT vuln_json
                FROM dependency_vulnerabilities
                WHERE {where_sql}
                ORDER BY kev_listed DESC, delta_priority_score DESC, cve_id ASC
                LIMIT ? OFFSET ?
                """,
                (*params, bounded_limit, bounded_offset),
            ).fetchall()
        items = [
            d for r in rows if (d := self._decode_json(r, "vuln_json")) is not None
        ]
        return items, total

    def list_api_secrets(
        self,
        scan_id: str,
        api_identity: str,
        *,
        provider: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int] | None:
        with self._database.connection() as conn:
            owns = conn.execute(
                "SELECT 1 FROM dependency_scans WHERE id = ? AND api_identity = ?",
                (scan_id, api_identity),
            ).fetchone()
            if owns is None:
                return None
            clauses = ["scan_id = ?"]
            params: list[Any] = [scan_id]
            if provider:
                clauses.append("LOWER(provider) = ?")
                params.append(provider.strip().lower())
            where_sql = " AND ".join(clauses)
            bounded_limit = max(1, min(limit, 200))
            bounded_offset = max(0, offset)
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM secret_intelligence WHERE {where_sql}",
                    tuple(params),
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT secret_json
                FROM secret_intelligence
                WHERE {where_sql}
                ORDER BY id ASC
                LIMIT ? OFFSET ?
                """,
                (*params, bounded_limit, bounded_offset),
            ).fetchall()
        items = [
            d for r in rows if (d := self._decode_json(r, "secret_json")) is not None
        ]
        return items, total

    def list_api_supply_chain(
        self,
        scan_id: str,
        api_identity: str,
        *,
        severity: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int] | None:
        with self._database.connection() as conn:
            owns = conn.execute(
                "SELECT 1 FROM dependency_scans WHERE id = ? AND api_identity = ?",
                (scan_id, api_identity),
            ).fetchone()
            if owns is None:
                return None
            clauses = ["scan_id = ?"]
            params: list[Any] = [scan_id]
            if severity:
                clauses.append("severity = ?")
                params.append(severity.strip().upper())
            where_sql = " AND ".join(clauses)
            bounded_limit = max(1, min(limit, 200))
            bounded_offset = max(0, offset)
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM supply_chain_findings WHERE {where_sql}",
                    tuple(params),
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT finding_json
                FROM supply_chain_findings
                WHERE {where_sql}
                ORDER BY
                    CASE severity
                        WHEN 'CRITICAL' THEN 5
                        WHEN 'HIGH' THEN 4
                        WHEN 'MEDIUM' THEN 3
                        WHEN 'LOW' THEN 2
                        ELSE 1
                    END DESC,
                    id ASC
                LIMIT ? OFFSET ?
                """,
                (*params, bounded_limit, bounded_offset),
            ).fetchall()
        items = [
            d for r in rows if (d := self._decode_json(r, "finding_json")) is not None
        ]
        return items, total

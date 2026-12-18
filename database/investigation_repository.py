from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from core.unified_intel.entities import sanitize_payload_dict, sanitize_text_for_secrets
from core.unified_intel.models import (
    AnalystNote,
    CorrelationResult,
    EntityAlias,
    EntityRelationship,
    EvidenceRecord,
    InvestigationPriority,
    InvestigationRecord,
    InvestigationStatus,
    NormalizedEntity,
    TimelineEvent,
    UnifiedRiskAssessment,
)
from database.connection import Database

logger = logging.getLogger(__name__)


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def make_tenant_scope(
    *, telegram_user_id: int | None = None, api_identity: str | None = None
) -> str:
    if telegram_user_id is not None and api_identity is None:
        return f"tg:{telegram_user_id}"
    if api_identity is not None and telegram_user_id is None:
        return f"api:{api_identity}"
    raise ValueError("Exactly one of telegram_user_id or api_identity is required.")


class InvestigationRepository:
    """Tenant-isolated SQLite repository for M13 entities, relationships, investigations, evidence, timelines, and risk."""

    def __init__(self, database: Database) -> None:
        self._database = database

    @staticmethod
    def _decode_json(raw: Any) -> Any:
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            return None

    # ------------------------------------------------------------------
    # Investigation Lifecycle CRUD
    # ------------------------------------------------------------------
    def create_investigation(
        self,
        *,
        investigation_id: str,
        telegram_user_id: int | None,
        api_identity: str | None,
        owner_label: str,
        title: str,
        description: str = "",
        status: InvestigationStatus = "OPEN",
        priority: InvestigationPriority = "MEDIUM",
        created_at: datetime | None = None,
    ) -> InvestigationRecord:
        now = _utc(created_at or datetime.now(UTC))
        scope = make_tenant_scope(
            telegram_user_id=telegram_user_id, api_identity=api_identity
        )
        clean_title = sanitize_text_for_secrets(title)[:256]
        clean_desc = sanitize_text_for_secrets(description)[:2000]
        now_iso = now.isoformat()
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    id, tenant_scope, telegram_user_id, api_identity, owner_label,
                    title, description, status, priority, overall_risk_score,
                    overall_risk_category, entity_count, evidence_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'UNKNOWN', 0, 0, ?, ?)
                """,
                (
                    investigation_id,
                    scope,
                    telegram_user_id,
                    api_identity,
                    owner_label[:128],
                    clean_title,
                    clean_desc,
                    status,
                    priority,
                    now_iso,
                    now_iso,
                ),
            )
        return InvestigationRecord(
            investigation_id=investigation_id,
            tenant_scope=scope,
            owner_label=owner_label[:128],
            title=clean_title,
            description=clean_desc,
            status=status,
            priority=priority,
            overall_risk_score=None,
            overall_risk_category="UNKNOWN",  # type: ignore[arg-type]
            entity_count=0,
            evidence_count=0,
            created_at=now,
            updated_at=now,
        )

    def get_investigation(
        self,
        investigation_id: str,
        *,
        tenant_scope: str,
    ) -> InvestigationRecord | None:
        with self._database.connection() as conn:
            row = conn.execute(
                "SELECT * FROM investigations WHERE id = ? AND tenant_scope = ?",
                (investigation_id, tenant_scope),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_investigation(row)

    def list_investigations(
        self,
        *,
        tenant_scope: str,
        status: InvestigationStatus | None = None,
        search: str | None = None,
        include_archived: bool = True,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[InvestigationRecord], int]:
        clauses = ["tenant_scope = ?"]
        params: list[Any] = [tenant_scope]
        if status:
            clauses.append("status = ?")
            params.append(status)
        elif not include_archived:
            clauses.append("status != 'ARCHIVED'")
        if search:
            pat = f"%{search.strip()}%"
            clauses.append("(title LIKE ? OR description LIKE ? OR id LIKE ?)")
            params.extend([pat, pat, pat])
        where_sql = " AND ".join(clauses)
        b_limit = max(1, min(limit, 100))
        b_offset = max(0, offset)
        with self._database.connection() as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM investigations WHERE {where_sql}",
                    tuple(params),
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM investigations
                WHERE {where_sql}
                ORDER BY updated_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, b_limit, b_offset),
            ).fetchall()
        return [self._row_to_investigation(r) for r in rows], total

    def update_investigation(
        self,
        investigation_id: str,
        *,
        tenant_scope: str,
        title: str | None = None,
        description: str | None = None,
        status: InvestigationStatus | None = None,
        priority: InvestigationPriority | None = None,
        updated_at: datetime | None = None,
    ) -> InvestigationRecord | None:
        now = _utc(updated_at or datetime.now(UTC))
        updates: list[str] = ["updated_at = ?"]
        params: list[Any] = [now.isoformat()]
        if title is not None:
            updates.append("title = ?")
            params.append(sanitize_text_for_secrets(title)[:256])
        if description is not None:
            updates.append("description = ?")
            params.append(sanitize_text_for_secrets(description)[:2000])
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        if priority is not None:
            updates.append("priority = ?")
            params.append(priority)

        params.extend([investigation_id, tenant_scope])
        with self._database.connection() as conn, conn:
            cur = conn.execute(
                f"UPDATE investigations SET {', '.join(updates)} WHERE id = ? AND tenant_scope = ?",
                tuple(params),
            )
            if cur.rowcount == 0:
                return None
        return self.get_investigation(investigation_id, tenant_scope=tenant_scope)

    def delete_or_archive_investigation(
        self,
        investigation_id: str,
        *,
        tenant_scope: str,
    ) -> bool:
        with self._database.connection() as conn, conn:
            cur = conn.execute(
                "DELETE FROM investigations WHERE id = ? AND tenant_scope = ?",
                (investigation_id, tenant_scope),
            )
            return cur.rowcount > 0

    def _refresh_counts(
        self, conn: Any, investigation_id: str, tenant_scope: str, updated_at: datetime
    ) -> None:
        ent_cnt = int(
            conn.execute(
                "SELECT COUNT(*) FROM investigation_entities WHERE investigation_id = ? AND tenant_scope = ?",
                (investigation_id, tenant_scope),
            ).fetchone()[0]
        )
        ev_cnt = int(
            conn.execute(
                "SELECT COUNT(*) FROM investigation_evidence WHERE investigation_id = ? AND tenant_scope = ?",
                (investigation_id, tenant_scope),
            ).fetchone()[0]
        )
        conn.execute(
            """
            UPDATE investigations
            SET entity_count = ?, evidence_count = ?, updated_at = ?
            WHERE id = ? AND tenant_scope = ?
            """,
            (ent_cnt, ev_cnt, _utc(updated_at).isoformat(), investigation_id, tenant_scope),
        )

    # ------------------------------------------------------------------
    # Entities, Aliases, Relationships, Correlations, Evidence, Notes, Timeline
    # ------------------------------------------------------------------
    def persist_correlated_bundle(
        self,
        *,
        investigation_id: str | None,
        tenant_scope: str,
        entities: Sequence[NormalizedEntity],
        aliases: Sequence[EntityAlias],
        relationships: Sequence[EntityRelationship],
        correlations: Sequence[CorrelationResult],
        evidence: Sequence[EvidenceRecord],
        timeline: Sequence[TimelineEvent],
        updated_at: datetime | None = None,
    ) -> None:
        now = _utc(updated_at or datetime.now(UTC))
        with self._database.connection() as conn, conn:
            for ent in entities:
                conn.execute(
                    """
                    INSERT INTO intelligence_entities (
                        tenant_scope, entity_id, entity_type, display_value, normalized_value,
                        first_seen_at, last_seen_at, confidence, sources_json, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_scope, entity_id) DO UPDATE SET
                        last_seen_at = MAX(intelligence_entities.last_seen_at, excluded.last_seen_at),
                        sources_json = excluded.sources_json,
                        metadata_json = excluded.metadata_json
                    """,
                    (
                        tenant_scope,
                        ent.entity_id,
                        ent.entity_type,
                        ent.display_value,
                        ent.normalized_value,
                        ent.first_seen_at.isoformat(),
                        ent.last_seen_at.isoformat(),
                        ent.confidence,
                        json.dumps(ent.source_references, ensure_ascii=False),
                        json.dumps(sanitize_payload_dict(ent.metadata), ensure_ascii=False),
                    ),
                )

            if aliases:
                conn.executemany(
                    """
                    INSERT INTO intelligence_entity_aliases (
                        tenant_scope, entity_id, alias_value, source_subsystem,
                        evidence_ref, confidence, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                    """,
                    [
                        (
                            tenant_scope,
                            a.entity_id,
                            a.alias_value,
                            a.source_subsystem,
                            a.evidence_ref,
                            a.confidence,
                            a.created_at.isoformat(),
                        )
                        for a in aliases
                    ],
                )

            for rel in relationships:
                conn.execute(
                    """
                    INSERT INTO entity_relationships (
                        tenant_scope, relationship_id, source_entity_id, target_entity_id,
                        relationship_type, observation_kind, evidence_ref, source_subsystem,
                        confidence, first_observed_at, last_observed_at, validity_status, explanation
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_scope, source_entity_id, target_entity_id, relationship_type, source_subsystem) DO UPDATE SET
                        last_observed_at = MAX(entity_relationships.last_observed_at, excluded.last_observed_at),
                        validity_status = excluded.validity_status,
                        explanation = excluded.explanation
                    """,
                    (
                        tenant_scope,
                        rel.relationship_id,
                        rel.source_entity_id,
                        rel.target_entity_id,
                        rel.relationship_type,
                        rel.observation_kind,
                        rel.evidence_ref,
                        rel.source_subsystem,
                        rel.confidence,
                        rel.first_observed_at.isoformat(),
                        rel.last_observed_at.isoformat(),
                        rel.validity_status,
                        rel.explanation,
                    ),
                )

            if investigation_id is not None:
                owns = conn.execute(
                    "SELECT 1 FROM investigations WHERE id = ? AND tenant_scope = ?",
                    (investigation_id, tenant_scope),
                ).fetchone()
                if owns is None:
                    return

                if entities:
                    conn.executemany(
                        """
                        INSERT INTO investigation_entities (
                            investigation_id, tenant_scope, entity_id, added_at, role
                        ) VALUES (?, ?, ?, ?, 'correlated') ON CONFLICT DO NOTHING
                        """,
                        [
                            (investigation_id, tenant_scope, e.entity_id, now.isoformat())
                            for e in entities
                        ],
                    )

                if correlations:
                    conn.executemany(
                        """
                        INSERT INTO correlation_results (
                            correlation_id, investigation_id, tenant_scope, rule_id,
                            source_entity_ids_json, target_entity_ids_json, evidence_summary,
                            confidence, explanation, source_timestamps_json, correlated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                        """,
                        [
                            (
                                c.correlation_id,
                                investigation_id,
                                tenant_scope,
                                c.rule_id,
                                json.dumps(c.source_entity_ids),
                                json.dumps(c.target_entity_ids),
                                c.evidence,
                                c.confidence,
                                c.explanation,
                                json.dumps(c.source_timestamps),
                                c.correlated_at.isoformat(),
                            )
                            for c in correlations
                        ],
                    )

                if evidence:
                    conn.executemany(
                        """
                        INSERT INTO investigation_evidence (
                            evidence_id, investigation_id, tenant_scope, entity_id,
                            evidence_type, source_subsystem, source_record_ref,
                            observed_at, collected_at, confidence, integrity_hash,
                            summary, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                        """,
                        [
                            (
                                ev.evidence_id,
                                investigation_id,
                                tenant_scope,
                                ev.entity_id,
                                ev.evidence_type,
                                ev.source_subsystem,
                                ev.source_record_ref,
                                ev.observed_at.isoformat(),
                                ev.collected_at.isoformat(),
                                ev.confidence,
                                ev.integrity_hash,
                                ev.summary,
                                json.dumps(sanitize_payload_dict(ev.payload), ensure_ascii=False),
                            )
                            for ev in evidence
                        ],
                    )

                if timeline:
                    conn.executemany(
                        """
                        INSERT INTO investigation_timeline (
                            event_id, investigation_id, tenant_scope, entity_id,
                            event_type, source_subsystem, evidence_ref, event_time,
                            ingested_at, summary, details_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                        """,
                        [
                            (
                                tl.event_id,
                                investigation_id,
                                tenant_scope,
                                tl.entity_id,
                                tl.event_type,
                                tl.source_subsystem,
                                tl.evidence_ref,
                                tl.event_time.isoformat(),
                                tl.ingested_at.isoformat(),
                                tl.summary,
                                json.dumps(sanitize_payload_dict(tl.details), ensure_ascii=False),
                            )
                            for tl in timeline
                        ],
                    )

                self._refresh_counts(conn, investigation_id, tenant_scope, now)

    def link_entity_to_investigation(
        self,
        *,
        investigation_id: str,
        tenant_scope: str,
        entity: NormalizedEntity,
        role: str = "subject",
        added_at: datetime | None = None,
    ) -> bool:
        now = _utc(added_at or datetime.now(UTC))
        with self._database.connection() as conn, conn:
            owns = conn.execute(
                "SELECT 1 FROM investigations WHERE id = ? AND tenant_scope = ?",
                (investigation_id, tenant_scope),
            ).fetchone()
            if owns is None:
                return False
            conn.execute(
                """
                INSERT INTO intelligence_entities (
                    tenant_scope, entity_id, entity_type, display_value, normalized_value,
                    first_seen_at, last_seen_at, confidence, sources_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_scope, entity_id) DO UPDATE SET
                    last_seen_at = MAX(intelligence_entities.last_seen_at, excluded.last_seen_at)
                """,
                (
                    tenant_scope,
                    entity.entity_id,
                    entity.entity_type,
                    entity.display_value,
                    entity.normalized_value,
                    entity.first_seen_at.isoformat(),
                    entity.last_seen_at.isoformat(),
                    entity.confidence,
                    json.dumps(entity.source_references),
                    json.dumps(sanitize_payload_dict(entity.metadata)),
                ),
            )
            conn.execute(
                """
                INSERT INTO investigation_entities (
                    investigation_id, tenant_scope, entity_id, added_at, role
                ) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                """,
                (investigation_id, tenant_scope, entity.entity_id, now.isoformat(), role[:32]),
            )
            self._refresh_counts(conn, investigation_id, tenant_scope, now)
            return True

    def unlink_entity_from_investigation(
        self,
        *,
        investigation_id: str,
        tenant_scope: str,
        entity_id: str,
        updated_at: datetime | None = None,
    ) -> bool:
        now = _utc(updated_at or datetime.now(UTC))
        with self._database.connection() as conn, conn:
            cur = conn.execute(
                "DELETE FROM investigation_entities WHERE investigation_id = ? AND tenant_scope = ? AND entity_id = ?",
                (investigation_id, tenant_scope, entity_id),
            )
            if cur.rowcount == 0:
                return False
            self._refresh_counts(conn, investigation_id, tenant_scope, now)
            return True

    def add_evidence(
        self,
        record: EvidenceRecord,
        *,
        tenant_scope: str,
    ) -> bool:
        with self._database.connection() as conn, conn:
            owns = conn.execute(
                "SELECT 1 FROM investigations WHERE id = ? AND tenant_scope = ?",
                (record.investigation_id, tenant_scope),
            ).fetchone()
            if owns is None:
                return False
            conn.execute(
                """
                INSERT INTO investigation_evidence (
                    evidence_id, investigation_id, tenant_scope, entity_id,
                    evidence_type, source_subsystem, source_record_ref,
                    observed_at, collected_at, confidence, integrity_hash,
                    summary, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                """,
                (
                    record.evidence_id,
                    record.investigation_id,
                    tenant_scope,
                    record.entity_id,
                    record.evidence_type,
                    record.source_subsystem,
                    record.source_record_ref,
                    record.observed_at.isoformat(),
                    record.collected_at.isoformat(),
                    record.confidence,
                    record.integrity_hash,
                    record.summary,
                    json.dumps(sanitize_payload_dict(record.payload), ensure_ascii=False),
                ),
            )
            self._refresh_counts(
                conn, record.investigation_id, tenant_scope, record.collected_at
            )
            return True

    def add_timeline_event(
        self,
        event: TimelineEvent,
        *,
        tenant_scope: str,
    ) -> None:
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO investigation_timeline (
                    event_id, investigation_id, tenant_scope, entity_id,
                    event_type, source_subsystem, evidence_ref, event_time,
                    ingested_at, summary, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING
                """,
                (
                    event.event_id,
                    event.investigation_id,
                    tenant_scope,
                    event.entity_id,
                    event.event_type,
                    event.source_subsystem,
                    event.evidence_ref,
                    event.event_time.isoformat(),
                    event.ingested_at.isoformat(),
                    event.summary,
                    json.dumps(sanitize_payload_dict(event.details), ensure_ascii=False),
                ),
            )

    def add_note(
        self,
        note: AnalystNote,
        *,
        tenant_scope: str,
    ) -> bool:
        with self._database.connection() as conn, conn:
            owns = conn.execute(
                "SELECT 1 FROM investigations WHERE id = ? AND tenant_scope = ?",
                (note.investigation_id, tenant_scope),
            ).fetchone()
            if owns is None:
                return False
            conn.execute(
                """
                INSERT INTO investigation_notes (
                    note_id, investigation_id, tenant_scope, author_label,
                    content, entity_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    note.note_id,
                    note.investigation_id,
                    tenant_scope,
                    note.author_label,
                    sanitize_text_for_secrets(note.content)[:4000],
                    note.entity_id,
                    note.created_at.isoformat(),
                ),
            )
            self._refresh_counts(
                conn, note.investigation_id, tenant_scope, note.created_at
            )
            return True

    def save_unified_risk_assessment(
        self,
        assessment: UnifiedRiskAssessment,
        *,
        tenant_scope: str,
    ) -> bool:
        encoded = json.dumps(
            assessment.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":")
        )
        with self._database.connection() as conn, conn:
            owns = conn.execute(
                "SELECT 1 FROM investigations WHERE id = ? AND tenant_scope = ?",
                (assessment.investigation_id, tenant_scope),
            ).fetchone()
            if owns is None:
                return False
            conn.execute(
                """
                INSERT INTO unified_risk_assessments (
                    assessment_id, investigation_id, tenant_scope,
                    overall_risk_score, overall_risk_category, confidence,
                    assessment_json, assessed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    assessment.assessment_id,
                    assessment.investigation_id,
                    tenant_scope,
                    assessment.overall_risk_score,
                    assessment.overall_risk_category.value,
                    assessment.confidence,
                    encoded,
                    assessment.assessed_at.isoformat(),
                ),
            )
            conn.execute(
                """
                UPDATE investigations
                SET overall_risk_score = ?, overall_risk_category = ?, updated_at = ?
                WHERE id = ? AND tenant_scope = ?
                """,
                (
                    assessment.overall_risk_score,
                    assessment.overall_risk_category.value,
                    assessment.assessed_at.isoformat(),
                    assessment.investigation_id,
                    tenant_scope,
                ),
            )
            return True

    def save_investigation_report(
        self,
        *,
        report_id: str,
        investigation_id: str,
        tenant_scope: str,
        report_payload: dict[str, Any],
        generated_at: datetime,
    ) -> None:
        encoded = json.dumps(
            sanitize_payload_dict(report_payload), ensure_ascii=False, separators=(",", ":")
        )
        with self._database.connection() as conn, conn:
            conn.execute(
                """
                INSERT INTO investigation_reports (
                    report_id, investigation_id, tenant_scope, report_json, generated_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    investigation_id,
                    tenant_scope,
                    encoded,
                    _utc(generated_at).isoformat(),
                ),
            )

    # ------------------------------------------------------------------
    # Tenant-Scoped Read Queries
    # ------------------------------------------------------------------
    def get_entity(
        self, entity_id: str, *, tenant_scope: str
    ) -> NormalizedEntity | None:
        with self._database.connection() as conn:
            row = conn.execute(
                "SELECT * FROM intelligence_entities WHERE entity_id = ? AND tenant_scope = ?",
                (entity_id, tenant_scope),
            ).fetchone()
        return self._row_to_entity(row) if row is not None else None

    def list_tenant_entities(self, *, tenant_scope: str) -> list[NormalizedEntity]:
        with self._database.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM intelligence_entities WHERE tenant_scope = ? ORDER BY last_seen_at DESC LIMIT 2000",
                (tenant_scope,),
            ).fetchall()
        return [self._row_to_entity(r) for r in rows]

    def list_tenant_relationships(self, *, tenant_scope: str) -> list[EntityRelationship]:
        with self._database.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM entity_relationships WHERE tenant_scope = ? ORDER BY last_observed_at DESC LIMIT 5000",
                (tenant_scope,),
            ).fetchall()
        return [self._row_to_relationship(r) for r in rows]

    def list_investigation_entities(
        self,
        investigation_id: str,
        *,
        tenant_scope: str,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[NormalizedEntity], int] | None:
        with self._database.connection() as conn:
            owns = conn.execute(
                "SELECT 1 FROM investigations WHERE id = ? AND tenant_scope = ?",
                (investigation_id, tenant_scope),
            ).fetchone()
            if owns is None:
                return None
            total = int(
                conn.execute(
                    "SELECT COUNT(*) FROM investigation_entities WHERE investigation_id = ? AND tenant_scope = ?",
                    (investigation_id, tenant_scope),
                ).fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT e.*
                FROM intelligence_entities e
                INNER JOIN investigation_entities ie
                    ON ie.tenant_scope = e.tenant_scope AND ie.entity_id = e.entity_id
                WHERE ie.investigation_id = ? AND ie.tenant_scope = ?
                ORDER BY ie.added_at DESC, e.entity_id ASC
                LIMIT ? OFFSET ?
                """,
                (investigation_id, tenant_scope, max(1, min(limit, 500)), max(0, offset)),
            ).fetchall()
        return [self._row_to_entity(r) for r in rows], total

    def list_investigation_aliases(
        self, investigation_id: str, *, tenant_scope: str
    ) -> list[EntityAlias]:
        with self._database.connection() as conn:
            rows = conn.execute(
                """
                SELECT a.*
                FROM intelligence_entity_aliases a
                INNER JOIN investigation_entities ie
                    ON ie.tenant_scope = a.tenant_scope AND ie.entity_id = a.entity_id
                WHERE ie.investigation_id = ? AND ie.tenant_scope = ?
                ORDER BY a.created_at DESC
                """,
                (investigation_id, tenant_scope),
            ).fetchall()
        return [
            EntityAlias(
                entity_id=str(r["entity_id"]),
                alias_value=str(r["alias_value"]),
                source_subsystem=str(r["source_subsystem"]),
                evidence_ref=str(r["evidence_ref"]),
                confidence=r["confidence"],
                created_at=datetime.fromisoformat(str(r["created_at"])),
            )
            for r in rows
        ]

    def list_investigation_evidence(
        self,
        investigation_id: str,
        *,
        tenant_scope: str,
        evidence_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[EvidenceRecord], int] | None:
        with self._database.connection() as conn:
            owns = conn.execute(
                "SELECT 1 FROM investigations WHERE id = ? AND tenant_scope = ?",
                (investigation_id, tenant_scope),
            ).fetchone()
            if owns is None:
                return None
            clauses = ["investigation_id = ?", "tenant_scope = ?"]
            params: list[Any] = [investigation_id, tenant_scope]
            if evidence_type:
                clauses.append("evidence_type = ?")
                params.append(evidence_type)
            where_sql = " AND ".join(clauses)
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM investigation_evidence WHERE {where_sql}",
                    tuple(params),
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM investigation_evidence
                WHERE {where_sql}
                ORDER BY collected_at DESC, observed_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, max(1, min(limit, 500)), max(0, offset)),
            ).fetchall()
        out = [
            EvidenceRecord(
                evidence_id=str(r["evidence_id"]),
                investigation_id=str(r["investigation_id"]),
                entity_id=r["entity_id"],
                evidence_type=r["evidence_type"],
                source_subsystem=str(r["source_subsystem"]),
                source_record_ref=str(r["source_record_ref"]),
                observed_at=datetime.fromisoformat(str(r["observed_at"])),
                collected_at=datetime.fromisoformat(str(r["collected_at"])),
                confidence=r["confidence"],
                integrity_hash=str(r["integrity_hash"]),
                summary=str(r["summary"]),
                payload=self._decode_json(r["payload_json"]) or {},
            )
            for r in rows
        ]
        return out, total

    def list_investigation_timeline(
        self,
        investigation_id: str,
        *,
        tenant_scope: str,
        event_type: str | None = None,
        entity_id: str | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[TimelineEvent], int] | None:
        with self._database.connection() as conn:
            owns = conn.execute(
                "SELECT 1 FROM investigations WHERE id = ? AND tenant_scope = ?",
                (investigation_id, tenant_scope),
            ).fetchone()
            if owns is None:
                return None
            clauses = ["investigation_id = ?", "tenant_scope = ?"]
            params: list[Any] = [investigation_id, tenant_scope]
            if event_type:
                clauses.append("event_type = ?")
                params.append(event_type)
            if entity_id:
                clauses.append("entity_id = ?")
                params.append(entity_id)
            if date_from:
                clauses.append("event_time >= ?")
                params.append(_utc(date_from).isoformat())
            if date_to:
                clauses.append("event_time <= ?")
                params.append(_utc(date_to).isoformat())
            where_sql = " AND ".join(clauses)
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM investigation_timeline WHERE {where_sql}",
                    tuple(params),
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM investigation_timeline
                WHERE {where_sql}
                ORDER BY event_time DESC, ingested_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, max(1, min(limit, 500)), max(0, offset)),
            ).fetchall()
        out = [
            TimelineEvent(
                event_id=str(r["event_id"]),
                investigation_id=str(r["investigation_id"]),
                entity_id=r["entity_id"],
                event_type=r["event_type"],
                source_subsystem=str(r["source_subsystem"]),
                evidence_ref=r["evidence_ref"],
                event_time=datetime.fromisoformat(str(r["event_time"])),
                ingested_at=datetime.fromisoformat(str(r["ingested_at"])),
                summary=str(r["summary"]),
                details=self._decode_json(r["details_json"]) or {},
            )
            for r in rows
        ]
        return out, total

    def list_investigation_notes(
        self, investigation_id: str, *, tenant_scope: str
    ) -> list[AnalystNote]:
        with self._database.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM investigation_notes
                WHERE investigation_id = ? AND tenant_scope = ?
                ORDER BY created_at DESC
                """,
                (investigation_id, tenant_scope),
            ).fetchall()
        return [
            AnalystNote(
                note_id=str(r["note_id"]),
                investigation_id=str(r["investigation_id"]),
                author_label=str(r["author_label"]),
                content=str(r["content"]),
                entity_id=r["entity_id"],
                created_at=datetime.fromisoformat(str(r["created_at"])),
            )
            for r in rows
        ]

    def list_investigation_correlations(
        self, investigation_id: str, *, tenant_scope: str
    ) -> list[CorrelationResult]:
        with self._database.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM correlation_results
                WHERE investigation_id = ? AND tenant_scope = ?
                ORDER BY correlated_at DESC
                """,
                (investigation_id, tenant_scope),
            ).fetchall()
        return [
            CorrelationResult(
                correlation_id=str(r["correlation_id"]),
                investigation_id=r["investigation_id"],
                rule_id=str(r["rule_id"]),
                source_entity_ids=self._decode_json(r["source_entity_ids_json"]) or [],
                target_entity_ids=self._decode_json(r["target_entity_ids_json"]) or [],
                evidence=str(r["evidence_summary"]),
                confidence=r["confidence"],
                explanation=str(r["explanation"]),
                source_timestamps=self._decode_json(r["source_timestamps_json"]) or [],
                correlated_at=datetime.fromisoformat(str(r["correlated_at"])),
            )
            for r in rows
        ]

    def get_latest_risk_assessment(
        self, investigation_id: str, *, tenant_scope: str
    ) -> UnifiedRiskAssessment | None:
        with self._database.connection() as conn:
            row = conn.execute(
                """
                SELECT assessment_json
                FROM unified_risk_assessments
                WHERE investigation_id = ? AND tenant_scope = ?
                ORDER BY assessed_at DESC
                LIMIT 1
                """,
                (investigation_id, tenant_scope),
            ).fetchone()
        if row is None:
            return None
        decoded = self._decode_json(row["assessment_json"])
        if not isinstance(decoded, dict):
            return None
        return UnifiedRiskAssessment(**decoded)

    @staticmethod
    def _row_to_investigation(r: Any) -> InvestigationRecord:
        return InvestigationRecord(
            investigation_id=str(r["id"]),
            tenant_scope=str(r["tenant_scope"]),
            owner_label=str(r["owner_label"]),
            title=str(r["title"]),
            description=str(r["description"]),
            status=r["status"],
            priority=r["priority"],
            overall_risk_score=r["overall_risk_score"],
            overall_risk_category=r["overall_risk_category"],
            entity_count=int(r["entity_count"]),
            evidence_count=int(r["evidence_count"]),
            created_at=datetime.fromisoformat(str(r["created_at"])),
            updated_at=datetime.fromisoformat(str(r["updated_at"])),
        )

    @classmethod
    def _row_to_entity(cls, r: Any) -> NormalizedEntity:
        return NormalizedEntity(
            entity_id=str(r["entity_id"]),
            entity_type=r["entity_type"],
            display_value=str(r["display_value"]),
            normalized_value=str(r["normalized_value"]),
            first_seen_at=datetime.fromisoformat(str(r["first_seen_at"])),
            last_seen_at=datetime.fromisoformat(str(r["last_seen_at"])),
            source_references=cls._decode_json(r["sources_json"]) or [],
            confidence=r["confidence"],
            tenant_scope=str(r["tenant_scope"]),
            metadata=cls._decode_json(r["metadata_json"]) or {},
        )

    @staticmethod
    def _row_to_relationship(r: Any) -> EntityRelationship:
        return EntityRelationship(
            relationship_id=str(r["relationship_id"]),
            source_entity_id=str(r["source_entity_id"]),
            target_entity_id=str(r["target_entity_id"]),
            relationship_type=r["relationship_type"],
            observation_kind=r["observation_kind"],
            evidence_ref=str(r["evidence_ref"]),
            source_subsystem=str(r["source_subsystem"]),
            confidence=r["confidence"],
            first_observed_at=datetime.fromisoformat(str(r["first_observed_at"])),
            last_observed_at=datetime.fromisoformat(str(r["last_observed_at"])),
            validity_status=r["validity_status"],
            explanation=str(r["explanation"]),
        )

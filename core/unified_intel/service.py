from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from html import escape as html_escape
from typing import Any
from uuid import uuid4

from core.dependency_intel.service import DependencyIntelService
from core.discovery.service import DiscoveryService
from core.domain_intel.service import DomainIntelService
from core.models import InvestigationEvent
from core.repo_scanner.service import RepoScannerService
from core.unified_intel.connectors import SubsystemIntelBundle, TenantIntelConnector
from core.unified_intel.correlator import build_bounded_graph, correlate_reports
from core.unified_intel.entities import (
    infer_target_entity_type,
    resolve_entity,
    sanitize_payload_dict,
    sanitize_text_for_secrets,
)
from core.unified_intel.models import (
    AnalystNote,
    CorrelationConfidence,
    EntityType,
    EvidenceRecord,
    EvidenceType,
    GraphSnapshot,
    InvestigationPriority,
    InvestigationRecord,
    InvestigationReport,
    InvestigationStatus,
    NormalizedEntity,
    ObservationKind,
    RelationshipType,
    TimelineEvent,
)
from core.unified_intel.risk_engine import assess_unified_investigation_risk
from core.vulnerabilities.service import VulnerabilityService
from database.connection import DatabaseError
from database.investigation_repository import InvestigationRepository, make_tenant_scope
from integrations.n8n_client import N8nClient

logger = logging.getLogger(__name__)


def _csv_safe(val: object) -> str:
    txt = str(val or "")
    if txt.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + txt
    return txt


class UnifiedInvestigationService:
    """Orchestrates M13 entity resolution, cross-milestone correlation, investigations, timelines, and unified risk."""

    def __init__(
        self,
        *,
        investigation_repository: InvestigationRepository,
        connector: TenantIntelConnector,
        domain_intel_service: DomainIntelService | None = None,
        discovery_service: DiscoveryService | None = None,
        vulnerability_service: VulnerabilityService | None = None,
        repo_scanner_service: RepoScannerService | None = None,
        dependency_intel_service: DependencyIntelService | None = None,
        n8n_client: N8nClient | None = None,
        enabled: bool = True,
        default_max_depth: int = 5,
        default_max_nodes: int = 500,
        default_max_edges: int = 1500,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._repo = investigation_repository
        self._connector = connector
        self._domain_intel = domain_intel_service
        self._discovery = discovery_service
        self._vuln = vulnerability_service
        self._repo_scanner = repo_scanner_service
        self._deps = dependency_intel_service
        self._n8n = n8n_client
        self._enabled = enabled
        self._max_depth = max(1, min(default_max_depth, 20))
        self._max_nodes = max(10, min(default_max_nodes, 2000))
        self._max_edges = max(10, min(default_max_edges, 5000))
        self._wall_clock = wall_clock

    @property
    def is_enabled(self) -> bool:
        return self._enabled

    async def create_investigation(
        self,
        *,
        title: str,
        description: str = "",
        priority: InvestigationPriority = "MEDIUM",
        initial_targets: Sequence[str] = (),
        run_missing_scans: bool = False,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
    ) -> InvestigationReport:
        now = self._wall_clock()
        inv_id = str(uuid4())
        scope = make_tenant_scope(
            telegram_user_id=telegram_user_id, api_identity=api_identity
        )
        owner_label = (
            f"api:{api_identity}"
            if api_identity is not None
            else f"tg:{telegram_user_id}"
        )

        await asyncio.to_thread(
            self._repo.create_investigation,
            investigation_id=inv_id,
            telegram_user_id=telegram_user_id,
            api_identity=api_identity,
            owner_label=owner_label,
            title=title,
            description=description,
            status="OPEN",
            priority=priority,
            created_at=now,
        )
        await asyncio.to_thread(
            self._repo.add_timeline_event,
            TimelineEvent(
                event_id=f"tl-{uuid4().hex[:16]}",
                investigation_id=inv_id,
                entity_id=None,
                event_type="status_changed",
                source_subsystem="M13",
                event_time=now,
                ingested_at=now,
                summary=f"Investigation created with status OPEN and priority {priority}.",
                details={"status": "OPEN", "priority": priority},
            ),
            tenant_scope=scope,
        )

        for target in initial_targets:
            await self.add_entity_target(
                investigation_id=inv_id,
                raw_target=target,
                telegram_user_id=telegram_user_id,
                api_identity=api_identity,
                correlate=False,
            )

        return await self.correlate_investigation(
            investigation_id=inv_id,
            telegram_user_id=telegram_user_id,
            api_identity=api_identity,
            run_missing_scans=run_missing_scans,
        )

    async def add_entity_target(
        self,
        *,
        investigation_id: str,
        raw_target: str,
        entity_type: EntityType | None = None,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
        correlate: bool = True,
        run_missing_scans: bool = False,
    ) -> tuple[NormalizedEntity, InvestigationReport | None]:
        scope = make_tenant_scope(
            telegram_user_id=telegram_user_id, api_identity=api_identity
        )
        now = self._wall_clock()
        if entity_type is None:
            resolved_type, canonical_raw = infer_target_entity_type(raw_target)
        else:
            resolved_type, canonical_raw = entity_type, raw_target.strip()

        ent = resolve_entity(
            entity_type=resolved_type,
            raw_value=canonical_raw,
            tenant_scope=scope,
            observed_at=now,
            source_ref=f"analyst:{scope}",
            confidence="CONFIRMED",
        )
        ok = await asyncio.to_thread(
            self._repo.link_entity_to_investigation,
            investigation_id=investigation_id,
            tenant_scope=scope,
            entity=ent,
            role="subject",
            added_at=now,
        )
        if not ok:
            raise LookupError("Investigation not found for this tenant.")

        await asyncio.to_thread(
            self._repo.add_timeline_event,
            TimelineEvent(
                event_id=f"tl-{uuid4().hex[:16]}",
                investigation_id=investigation_id,
                entity_id=ent.entity_id,
                event_type="entity_first_observed",
                source_subsystem="M13",
                event_time=now,
                ingested_at=now,
                summary=f"Entity added to investigation: {ent.entity_type} {ent.display_value}.",
            ),
            tenant_scope=scope,
        )
        rep = (
            await self.correlate_investigation(
                investigation_id=investigation_id,
                telegram_user_id=telegram_user_id,
                api_identity=api_identity,
                run_missing_scans=run_missing_scans,
            )
            if correlate
            else None
        )
        return ent, rep

    async def correlate_target(
        self,
        *,
        raw_target: str,
        entity_type: EntityType | None = None,
        run_missing_scans: bool = False,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
    ) -> InvestigationReport:
        """Correlate existing (or optionally freshly triggered) M8-M12 intelligence for a target into a workspace investigation."""
        return await self.create_investigation(
            title=f"Unified Investigation: {raw_target.strip()[:120]}",
            description="Automated cross-milestone M8-M12 correlation and risk assessment.",
            priority="MEDIUM",
            initial_targets=[raw_target] if entity_type is None else [],
            run_missing_scans=run_missing_scans,
            telegram_user_id=telegram_user_id,
            api_identity=api_identity,
        )

    async def correlate_investigation(
        self,
        *,
        investigation_id: str,
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
        run_missing_scans: bool = False,
    ) -> InvestigationReport:
        scope = make_tenant_scope(
            telegram_user_id=telegram_user_id, api_identity=api_identity
        )
        now = self._wall_clock()
        inv = await asyncio.to_thread(
            self._repo.get_investigation, investigation_id, tenant_scope=scope
        )
        if inv is None:
            raise LookupError("Investigation not found for this tenant.")

        linked_res = await asyncio.to_thread(
            self._repo.list_investigation_entities,
            investigation_id,
            tenant_scope=scope,
            limit=500,
        )
        seed_entities = linked_res[0] if linked_res is not None else []

        bundle: SubsystemIntelBundle = await asyncio.to_thread(
            self._connector.collect_for_entities,
            entities=seed_entities,
            telegram_user_id=telegram_user_id,
            api_identity=api_identity,
        )

        # Optional safe on-demand execution when persisted subsystem intelligence is missing
        if run_missing_scans and seed_entities:
            m8_targets_present = {r.normalized_target.lower() for r in bundle.m8_reports}
            m12_repos_present = {r.full_name.lower() for r in bundle.m12_reports}
            for ent in seed_entities[:5]:
                if (
                    ent.entity_type in {"domain", "ipv4", "ipv6"}
                    and ent.normalized_value.lower() not in m8_targets_present
                    and self._domain_intel is not None
                ):
                    try:
                        m8_rep = await self._domain_intel.analyze(
                            ent.normalized_value,
                            telegram_user_id=telegram_user_id,
                            api_identity=api_identity,
                        )
                        bundle.m8_reports.append(m8_rep)
                    except Exception as exc:  # noqa: BLE001
                        logger.warning("On-demand M8 lookup failed (%s).", type(exc).__name__)
                if (
                    ent.entity_type == "repository"
                    and ent.normalized_value.lower() not in m12_repos_present
                    and self._deps is not None
                ):
                    try:
                        m12_rep = await self._deps.scan_repository(
                            ent.display_value,
                            telegram_user_id=telegram_user_id,
                            api_identity=api_identity,
                        )
                        bundle.m12_reports.append(m12_rep)
                    except Exception as exc:  # noqa: BLE001
                        logger.warning("On-demand M12 scan failed (%s).", type(exc).__name__)

        correlated = correlate_reports(
            investigation_id=investigation_id,
            tenant_scope=scope,
            now=now,
            m8_reports=bundle.m8_reports,
            m9_reports=bundle.m9_reports,
            m10_reports=bundle.m10_reports,
            m11_reports=bundle.m11_reports,
            m12_reports=bundle.m12_reports,
        )

        await asyncio.to_thread(
            self._repo.persist_correlated_bundle,
            investigation_id=investigation_id,
            tenant_scope=scope,
            entities=correlated.entities,
            aliases=correlated.aliases,
            relationships=correlated.relationships,
            correlations=correlated.correlations,
            evidence=correlated.evidence,
            timeline=correlated.timeline,
            updated_at=now,
        )

        ev_list_res = await asyncio.to_thread(
            self._repo.list_investigation_evidence,
            investigation_id,
            tenant_scope=scope,
            limit=500,
        )
        all_evidence = ev_list_res[0] if ev_list_res else []

        assessment = assess_unified_investigation_risk(
            investigation_id=investigation_id,
            assessment_id=str(uuid4()),
            m8_reports=bundle.m8_reports,
            m10_reports=bundle.m10_reports,
            m11_reports=bundle.m11_reports,
            m12_reports=bundle.m12_reports,
            extra_evidence=all_evidence,
            assessed_at=now,
        )
        await asyncio.to_thread(
            self._repo.save_unified_risk_assessment, assessment, tenant_scope=scope
        )
        await asyncio.to_thread(
            self._repo.add_timeline_event,
            TimelineEvent(
                event_id=f"tl-{uuid4().hex[:16]}",
                investigation_id=investigation_id,
                entity_id=None,
                event_type="risk_assessed",
                source_subsystem="M13",
                event_time=now,
                ingested_at=now,
                summary=assessment.explanation[:500],
            ),
            tenant_scope=scope,
        )

        report = await self.build_investigation_report(
            investigation_id=investigation_id,
            tenant_scope=scope,
            persist=True,
        )
        if report is None:
            raise LookupError("Investigation disappeared during correlation.")

        if self._n8n is not None:
            event = InvestigationEvent(
                investigation_id=report.investigation.investigation_id,
                title=report.investigation.title,
                status=report.investigation.status,
                priority=report.investigation.priority,
                overall_risk_score=assessment.overall_risk_score,
                overall_risk_category=assessment.overall_risk_category,
                entity_count=report.investigation.entity_count,
                evidence_count=report.investigation.evidence_count,
                correlation_id=report.investigation.investigation_id,
                occurred_at=now,
            )
            try:
                await self._n8n.send_investigation_event(event)
            except Exception as exc:  # noqa: BLE001
                logger.warning("n8n investigation webhook failed (%s).", type(exc).__name__)

        return report

    def build_graph_snapshot(
        self,
        *,
        tenant_scope: str,
        seed_entity_ids: Sequence[str],
        max_depth: int | None = None,
        max_nodes: int | None = None,
        max_edges: int | None = None,
        entity_types: Sequence[EntityType] | None = None,
        relationship_types: Sequence[RelationshipType] | None = None,
        min_confidence: CorrelationConfidence | None = None,
        observation_kinds: Sequence[ObservationKind] | None = None,
    ) -> GraphSnapshot:
        all_ents = self._repo.list_tenant_entities(tenant_scope=tenant_scope)
        all_rels = self._repo.list_tenant_relationships(tenant_scope=tenant_scope)
        return build_bounded_graph(
            seed_entity_ids=seed_entity_ids,
            all_entities=all_ents,
            all_relationships=all_rels,
            max_depth=max(1, min(max_depth or self._max_depth, 20)),
            max_nodes=max(1, min(max_nodes or self._max_nodes, 2000)),
            max_edges=max(1, min(max_edges or self._max_edges, 5000)),
            entity_types=entity_types,
            relationship_types=relationship_types,
            min_confidence=min_confidence,
            observation_kinds=observation_kinds,
        )

    async def get_investigation_graph(
        self,
        *,
        investigation_id: str,
        tenant_scope: str,
        max_depth: int | None = None,
        max_nodes: int | None = None,
        max_edges: int | None = None,
        entity_types: Sequence[EntityType] | None = None,
        relationship_types: Sequence[RelationshipType] | None = None,
        min_confidence: CorrelationConfidence | None = None,
        observation_kinds: Sequence[ObservationKind] | None = None,
    ) -> GraphSnapshot | None:
        ent_res = await asyncio.to_thread(
            self._repo.list_investigation_entities,
            investigation_id,
            tenant_scope=tenant_scope,
            limit=500,
        )
        if ent_res is None:
            return None
        seeds = [e.entity_id for e in ent_res[0]]
        return await asyncio.to_thread(
            self.build_graph_snapshot,
            tenant_scope=tenant_scope,
            seed_entity_ids=seeds,
            max_depth=max_depth,
            max_nodes=max_nodes,
            max_edges=max_edges,
            entity_types=entity_types,
            relationship_types=relationship_types,
            min_confidence=min_confidence,
            observation_kinds=observation_kinds,
        )

    async def add_manual_evidence(
        self,
        *,
        investigation_id: str,
        tenant_scope: str,
        entity_id: str | None,
        evidence_type: EvidenceType,
        summary: str,
        source_record_ref: str = "analyst-submission",
        confidence: CorrelationConfidence = "HIGH",
        payload: dict[str, Any] | None = None,
    ) -> EvidenceRecord | None:
        now = self._wall_clock()
        clean_summary = sanitize_text_for_secrets(summary)[:500]
        clean_payload = sanitize_payload_dict(payload or {})
        encoded = json.dumps(clean_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        rec = EvidenceRecord(
            evidence_id=f"ev-{uuid4().hex[:16]}",
            investigation_id=investigation_id,
            entity_id=entity_id,
            evidence_type=evidence_type,
            source_subsystem="ANALYST",
            source_record_ref=source_record_ref[:256],
            observed_at=now,
            collected_at=now,
            confidence=confidence,
            integrity_hash=digest,
            summary=clean_summary,
            payload=clean_payload,
        )
        saved = await asyncio.to_thread(self._repo.add_evidence, rec, tenant_scope=tenant_scope)
        if not saved:
            return None
        await asyncio.to_thread(
            self._repo.add_timeline_event,
            TimelineEvent(
                event_id=f"tl-{uuid4().hex[:16]}",
                investigation_id=investigation_id,
                entity_id=entity_id,
                event_type="evidence_added",
                source_subsystem="ANALYST",
                evidence_ref=rec.evidence_id,
                event_time=now,
                ingested_at=now,
                summary=f"Manual evidence added ({evidence_type}): {clean_summary[:200]}",
            ),
            tenant_scope=tenant_scope,
        )
        return rec

    async def add_analyst_note(
        self,
        *,
        investigation_id: str,
        tenant_scope: str,
        author_label: str,
        content: str,
        entity_id: str | None = None,
    ) -> AnalystNote | None:
        now = self._wall_clock()
        clean_content = sanitize_text_for_secrets(content)[:4000]
        note = AnalystNote(
            note_id=f"note-{uuid4().hex[:16]}",
            investigation_id=investigation_id,
            author_label=author_label[:128],
            content=clean_content,
            entity_id=entity_id,
            created_at=now,
        )
        ok = await asyncio.to_thread(self._repo.add_note, note, tenant_scope=tenant_scope)
        if not ok:
            return None
        await asyncio.to_thread(
            self._repo.add_timeline_event,
            TimelineEvent(
                event_id=f"tl-{uuid4().hex[:16]}",
                investigation_id=investigation_id,
                entity_id=entity_id,
                event_type="analyst_note_added",
                source_subsystem="ANALYST",
                evidence_ref=note.note_id,
                event_time=now,
                ingested_at=now,
                summary=f"Analyst note recorded by {note.author_label}: {clean_content[:180]}",
            ),
            tenant_scope=tenant_scope,
        )
        return note

    async def update_investigation(
        self,
        *,
        investigation_id: str,
        tenant_scope: str,
        title: str | None = None,
        description: str | None = None,
        status: InvestigationStatus | None = None,
        priority: InvestigationPriority | None = None,
    ) -> InvestigationRecord | None:
        now = self._wall_clock()
        updated = await asyncio.to_thread(
            self._repo.update_investigation,
            investigation_id,
            tenant_scope=tenant_scope,
            title=title,
            description=description,
            status=status,
            priority=priority,
            updated_at=now,
        )
        if updated is None:
            return None
        if status is not None or priority is not None:
            await asyncio.to_thread(
                self._repo.add_timeline_event,
                TimelineEvent(
                    event_id=f"tl-{uuid4().hex[:16]}",
                    investigation_id=investigation_id,
                    entity_id=None,
                    event_type="status_changed",
                    source_subsystem="M13",
                    event_time=now,
                    ingested_at=now,
                    summary=f"Investigation updated: status={updated.status}, priority={updated.priority}.",
                ),
                tenant_scope=tenant_scope,
            )
        return updated

    async def build_investigation_report(
        self,
        *,
        investigation_id: str,
        tenant_scope: str,
        persist: bool = False,
    ) -> InvestigationReport | None:
        inv = await asyncio.to_thread(
            self._repo.get_investigation, investigation_id, tenant_scope=tenant_scope
        )
        if inv is None:
            return None
        ents_res = await asyncio.to_thread(
            self._repo.list_investigation_entities,
            investigation_id,
            tenant_scope=tenant_scope,
            limit=500,
        )
        entities = ents_res[0] if ents_res else []
        aliases = await asyncio.to_thread(
            self._repo.list_investigation_aliases, investigation_id, tenant_scope=tenant_scope
        )
        graph = await asyncio.to_thread(
            self.build_graph_snapshot,
            tenant_scope=tenant_scope,
            seed_entity_ids=[e.entity_id for e in entities],
        )
        correlations = await asyncio.to_thread(
            self._repo.list_investigation_correlations,
            investigation_id,
            tenant_scope=tenant_scope,
        )
        ev_res = await asyncio.to_thread(
            self._repo.list_investigation_evidence,
            investigation_id,
            tenant_scope=tenant_scope,
            limit=500,
        )
        evidence = ev_res[0] if ev_res else []
        notes = await asyncio.to_thread(
            self._repo.list_investigation_notes, investigation_id, tenant_scope=tenant_scope
        )
        tl_res = await asyncio.to_thread(
            self._repo.list_investigation_timeline,
            investigation_id,
            tenant_scope=tenant_scope,
            limit=500,
        )
        timeline = tl_res[0] if tl_res else []
        risk_assessment = await asyncio.to_thread(
            self._repo.get_latest_risk_assessment,
            investigation_id,
            tenant_scope=tenant_scope,
        )
        now = self._wall_clock()
        rep = InvestigationReport(
            investigation=inv,
            entities=entities,
            aliases=aliases,
            graph=graph,
            correlations=correlations,
            evidence=evidence,
            notes=notes,
            timeline=timeline,
            risk_assessment=risk_assessment,
            generated_at=now,
        )
        if persist:
            try:
                await asyncio.to_thread(
                    self._repo.save_investigation_report,
                    report_id=str(uuid4()),
                    investigation_id=investigation_id,
                    tenant_scope=tenant_scope,
                    report_payload=rep.model_dump(mode="json"),
                    generated_at=now,
                )
            except DatabaseError as exc:
                logger.warning("Failed storing investigation report snapshot (%s).", type(exc).__name__)
        return rep


def export_investigation_report_json(report: InvestigationReport) -> bytes:
    return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False).encode("utf-8")


def export_investigation_report_csv(report: InvestigationReport) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "section",
            "id_or_type",
            "subsystem_or_rel",
            "entity_or_source",
            "target_or_ref",
            "confidence_or_severity",
            "timestamp",
            "summary",
        ]
    )
    for ent in report.entities:
        writer.writerow(
            [
                _csv_safe("entity"),
                _csv_safe(ent.entity_type),
                _csv_safe(", ".join(ent.source_references[:3])),
                _csv_safe(ent.entity_id),
                _csv_safe(ent.display_value),
                _csv_safe(ent.confidence),
                _csv_safe(ent.last_seen_at.isoformat()),
                _csv_safe(f"First seen: {ent.first_seen_at.isoformat()}"),
            ]
        )
    for rel in report.graph.edges:
        writer.writerow(
            [
                _csv_safe("relationship"),
                _csv_safe(rel.relationship_type),
                _csv_safe(f"{rel.source_subsystem}:{rel.observation_kind}"),
                _csv_safe(rel.source_entity_id),
                _csv_safe(rel.target_entity_id),
                _csv_safe(rel.confidence),
                _csv_safe(rel.last_observed_at.isoformat()),
                _csv_safe(rel.explanation),
            ]
        )
    for ev in report.evidence:
        writer.writerow(
            [
                _csv_safe("evidence"),
                _csv_safe(ev.evidence_type),
                _csv_safe(ev.source_subsystem),
                _csv_safe(ev.entity_id or ""),
                _csv_safe(ev.source_record_ref),
                _csv_safe(ev.confidence),
                _csv_safe(ev.observed_at.isoformat()),
                _csv_safe(ev.summary),
            ]
        )
    for tl in report.timeline:
        writer.writerow(
            [
                _csv_safe("timeline"),
                _csv_safe(tl.event_type),
                _csv_safe(tl.source_subsystem),
                _csv_safe(tl.entity_id or ""),
                _csv_safe(tl.evidence_ref or ""),
                _csv_safe("event"),
                _csv_safe(tl.event_time.isoformat()),
                _csv_safe(tl.summary),
            ]
        )
    return buf.getvalue().encode("utf-8")


def format_telegram_investigation_report(report: InvestigationReport) -> str:
    inv = report.investigation
    ra = report.risk_assessment
    score_txt = (
        f"{inv.overall_risk_score}/100 ({inv.overall_risk_category.value})"
        if inv.overall_risk_score is not None
        else f"N/A ({inv.overall_risk_category.value})"
    )
    lines = [
        f"<b>DELTA Unified Investigation</b> — <code>{html_escape(inv.title)}</code>",
        f"<b>ID:</b> <code>{html_escape(inv.investigation_id)}</code>",
        f"<b>Status:</b> {html_escape(inv.status)} | <b>Priority:</b> {html_escape(inv.priority)} | <b>Unified Risk:</b> {html_escape(score_txt)}",
        f"<b>Entities:</b> {inv.entity_count} | <b>Graph Edges:</b> {len(report.graph.edges)} | <b>Evidence:</b> {inv.evidence_count}",
    ]
    if ra is not None:
        if ra.official_cvss_max is not None or ra.kev_match_count:
            lines.append(
                f"<b>External CVE Metrics:</b> Max CVSS={ra.official_cvss_max or 'N/A'} | KEV={ra.kev_match_count}"
            )
        if ra.missing_intelligence:
            lines.append(
                f"<b>Missing Intel:</b> {html_escape(', '.join(ra.missing_intelligence[:3]))}"
            )
        if ra.recommended_actions:
            lines.append(f"<b>Next Action:</b> {html_escape(ra.recommended_actions[0])}")
    lines.append(
        f"Subcommands: <code>/investigation_graph {html_escape(inv.investigation_id)}</code> | <code>/investigation_risk {html_escape(inv.investigation_id)}</code>"
    )
    return "\n".join(lines)

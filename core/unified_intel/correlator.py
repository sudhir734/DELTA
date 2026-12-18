from __future__ import annotations

import hashlib
import ipaddress
import json
from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from core.dependency_intel.models import DependencyIntelReport
from core.discovery.models import DiscoveryReport
from core.domain_intel.models import DomainIntelReport
from core.repo_scanner.models import RepoScanReport
from core.unified_intel.entities import (
    normalize_hostname,
    resolve_entity,
    sanitize_payload_dict,
)
from core.unified_intel.models import (
    CorrelationConfidence,
    CorrelationResult,
    EntityAlias,
    EntityRelationship,
    EntityType,
    EvidenceRecord,
    EvidenceType,
    GraphSnapshot,
    NormalizedEntity,
    ObservationKind,
    RelationshipType,
    TimelineEvent,
    TimelineEventType,
)
from core.vulnerabilities.models import VulnerabilityAssessmentReport

_CONF_RANK: dict[CorrelationConfidence, int] = {
    "CONFIRMED": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INSUFFICIENT": 1,
}


def _utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _stable_id(prefix: str, seed: str, length: int = 20) -> str:
    return f"{prefix}-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:length]}"


def _payload_hash(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _map_m10_confidence(match_conf: str) -> CorrelationConfidence:
    low = match_conf.lower()
    if low == "confirmed_version_match":
        return "CONFIRMED"
    if low == "probable_product_match":
        return "MEDIUM"
    if low == "possible_technology_match":
        return "LOW"
    return "INSUFFICIENT"


@dataclass
class CorrelatedBundle:
    entities: list[NormalizedEntity] = field(default_factory=list)
    aliases: list[EntityAlias] = field(default_factory=list)
    relationships: list[EntityRelationship] = field(default_factory=list)
    correlations: list[CorrelationResult] = field(default_factory=list)
    evidence: list[EvidenceRecord] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)


def correlate_reports(
    *,
    investigation_id: str,
    tenant_scope: str,
    now: datetime | None = None,
    m8_reports: Sequence[DomainIntelReport] = (),
    m9_reports: Sequence[DiscoveryReport] = (),
    m10_reports: Sequence[VulnerabilityAssessmentReport] = (),
    m11_reports: Sequence[RepoScanReport] = (),
    m12_reports: Sequence[DependencyIntelReport] = (),
) -> CorrelatedBundle:
    """Deterministically correlate existing M8-M12 intelligence reports without inventing ownership."""
    ingested_at = _utc(now)
    entities: dict[str, NormalizedEntity] = {}
    aliases: dict[tuple[str, str], EntityAlias] = {}
    rels: dict[tuple[str, str, RelationshipType, str], EntityRelationship] = {}
    correlations: dict[str, CorrelationResult] = {}
    evidence_map: dict[str, EvidenceRecord] = {}
    timeline_map: dict[str, TimelineEvent] = {}

    def _upsert_entity(
        *,
        entity_type: EntityType,
        raw_value: str,
        observed_at: datetime,
        source_ref: str,
        confidence: CorrelationConfidence = "MEDIUM",
        metadata: dict[str, Any] | None = None,
        ecosystem_hint: str | None = None,
        version_hint: str | None = None,
    ) -> NormalizedEntity | None:
        try:
            ent = resolve_entity(
                entity_type=entity_type,
                raw_value=raw_value,
                tenant_scope=tenant_scope,
                observed_at=observed_at,
                source_ref=source_ref,
                confidence=confidence,
                metadata=metadata,
                ecosystem_hint=ecosystem_hint,
                version_hint=version_hint,
            )
        except ValueError:
            return None

        existing = entities.get(ent.entity_id)
        if existing is None:
            entities[ent.entity_id] = ent
            return ent

        first_seen = min(existing.first_seen_at, ent.first_seen_at)
        last_seen = max(existing.last_seen_at, ent.last_seen_at)
        sources = sorted(set(existing.source_references) | set(ent.source_references))[:25]
        best_conf = (
            ent.confidence
            if _CONF_RANK[ent.confidence] > _CONF_RANK[existing.confidence]
            else existing.confidence
        )
        merged_meta = {**existing.metadata, **ent.metadata}
        entities[ent.entity_id] = existing.model_copy(
            update={
                "first_seen_at": first_seen,
                "last_seen_at": last_seen,
                "source_references": sources,
                "confidence": best_conf,
                "metadata": merged_meta,
            }
        )
        return entities[ent.entity_id]

    def _add_alias(
        entity_id: str,
        alias_value: str,
        source_subsystem: str,
        evidence_ref: str,
        confidence: CorrelationConfidence,
        created_at: datetime,
    ) -> None:
        cleaned_alias = alias_value.strip()[:512]
        if not cleaned_alias:
            return
        key = (entity_id, cleaned_alias)
        if key not in aliases:
            aliases[key] = EntityAlias(
                entity_id=entity_id,
                alias_value=cleaned_alias,
                source_subsystem=source_subsystem,
                evidence_ref=evidence_ref,
                confidence=confidence,
                created_at=_utc(created_at),
            )

    def _add_rel(
        *,
        source_id: str,
        target_id: str,
        rel_type: RelationshipType,
        kind: ObservationKind,
        evidence_ref: str,
        source_subsystem: str,
        confidence: CorrelationConfidence,
        observed_at: datetime,
        explanation: str,
    ) -> None:
        if source_id == target_id:
            return
        obs_ts = _utc(observed_at)
        key = (source_id, target_id, rel_type, source_subsystem)
        prev = rels.get(key)
        if prev is None:
            rid = _stable_id("rel", f"{source_id}|{target_id}|{rel_type}|{source_subsystem}")
            rels[key] = EntityRelationship(
                relationship_id=rid,
                source_entity_id=source_id,
                target_entity_id=target_id,
                relationship_type=rel_type,
                observation_kind=kind,
                evidence_ref=evidence_ref[:256],
                source_subsystem=source_subsystem,
                confidence=confidence,
                first_observed_at=obs_ts,
                last_observed_at=obs_ts,
                validity_status="active",
                explanation=explanation[:500],
            )
        else:
            best_conf = (
                confidence
                if _CONF_RANK[confidence] > _CONF_RANK[prev.confidence]
                else prev.confidence
            )
            rels[key] = prev.model_copy(
                update={
                    "first_observed_at": min(prev.first_observed_at, obs_ts),
                    "last_observed_at": max(prev.last_observed_at, obs_ts),
                    "confidence": best_conf,
                }
            )

    def _add_evidence(
        *,
        entity_id: str | None,
        ev_type: EvidenceType,
        subsystem: str,
        record_ref: str,
        observed_at: datetime,
        confidence: CorrelationConfidence,
        summary: str,
        payload: dict[str, Any],
    ) -> None:
        clean_payload = sanitize_payload_dict(payload)
        ev_id = _stable_id(
            "ev", f"{investigation_id}|{subsystem}|{record_ref}|{ev_type}|{summary}"
        )
        if ev_id in evidence_map:
            return
        evidence_map[ev_id] = EvidenceRecord(
            evidence_id=ev_id,
            investigation_id=investigation_id,
            entity_id=entity_id,
            evidence_type=ev_type,
            source_subsystem=subsystem,
            source_record_ref=record_ref[:256],
            observed_at=_utc(observed_at),
            collected_at=ingested_at,
            confidence=confidence,
            integrity_hash=_payload_hash(clean_payload),
            summary=summary[:500],
            payload=clean_payload,
        )

    def _add_timeline(
        *,
        entity_id: str | None,
        ev_type: TimelineEventType,
        subsystem: str,
        evidence_ref: str | None,
        event_time: datetime,
        summary: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        tl_id = _stable_id(
            "tl",
            f"{investigation_id}|{ev_type}|{subsystem}|{entity_id or ''}|{_utc(event_time).isoformat()}|{summary}",
        )
        if tl_id in timeline_map:
            return
        timeline_map[tl_id] = TimelineEvent(
            event_id=tl_id,
            investigation_id=investigation_id,
            entity_id=entity_id,
            event_type=ev_type,
            source_subsystem=subsystem,
            evidence_ref=evidence_ref[:256] if evidence_ref else None,
            event_time=_utc(event_time),
            ingested_at=ingested_at,
            summary=summary[:500],
            details=sanitize_payload_dict(details or {}),
        )

    def _add_correlation(
        *,
        rule_id: str,
        sources: list[str],
        targets: list[str],
        evidence: str,
        confidence: CorrelationConfidence,
        explanation: str,
        timestamps: list[str],
    ) -> None:
        cid = _stable_id(
            "corr",
            f"{rule_id}|{'|'.join(sorted(sources))}|{'|'.join(sorted(targets))}",
        )
        if cid in correlations:
            return
        correlations[cid] = CorrelationResult(
            correlation_id=cid,
            investigation_id=investigation_id,
            rule_id=rule_id,
            source_entity_ids=sorted(set(sources)),
            target_entity_ids=sorted(set(targets)),
            evidence=evidence[:500],
            confidence=confidence,
            explanation=explanation[:500],
            source_timestamps=sorted(set(timestamps))[:10],
            correlated_at=ingested_at,
        )

    # Track normalized URLs discovered across M9 so M11/M12 references can cross-correlate
    m9_urls_by_id: dict[str, tuple[NormalizedEntity, str, datetime]] = {}
    ip_to_domains: dict[str, list[str]] = defaultdict(list)

    # ------------------------------------------------------------------
    # M8: Domain & IP Intelligence
    # ------------------------------------------------------------------
    for m8 in m8_reports:
        ref = f"m8:{m8.scan_id}"
        target_type: EntityType = "domain"
        if str(m8.target_type) == "ip":
            try:
                ip_v = ipaddress.ip_address(m8.normalized_target)
                target_type = "ipv4" if ip_v.version == 4 else "ipv6"
            except ValueError:
                continue
        primary = _upsert_entity(
            entity_type=target_type,
            raw_value=m8.normalized_target,
            observed_at=m8.scan_timestamp,
            source_ref=ref,
            confidence="CONFIRMED",
            metadata={"risk_category": m8.risk_category.value, "risk_score": m8.risk_score},
        )
        if primary is None:
            continue
        if m8.submitted_target.strip().lower() != primary.normalized_value:
            _add_alias(
                primary.entity_id,
                m8.submitted_target.strip(),
                "M8",
                ref,
                "CONFIRMED",
                m8.scan_timestamp,
            )
        _add_evidence(
            entity_id=primary.entity_id,
            ev_type="domain_intelligence",
            subsystem="M8",
            record_ref=ref,
            observed_at=m8.scan_timestamp,
            confidence="HIGH",
            summary=f"M8 analysis completed ({m8.risk_category.value}, score={m8.risk_score}).",
            payload={"scan_id": m8.scan_id, "risk_score": m8.risk_score, "risk_category": m8.risk_category.value},
        )
        _add_timeline(
            entity_id=primary.entity_id,
            ev_type="dns_observation",
            subsystem="M8",
            evidence_ref=ref,
            event_time=m8.dns.retrieved_at,
            summary=f"DNS resolution for {primary.display_value}: {len(m8.resolved_ips)} IP(s).",
            details={"resolved_ips": m8.resolved_ips[:10]},
        )

        # DNS -> IPs
        for ip_str in m8.resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            ip_type: EntityType = "ipv4" if ip_obj.version == 4 else "ipv6"
            ip_ent = _upsert_entity(
                entity_type=ip_type,
                raw_value=str(ip_obj),
                observed_at=m8.dns.retrieved_at,
                source_ref=ref,
                confidence="CONFIRMED",
            )
            if ip_ent is not None and target_type == "domain":
                _add_rel(
                    source_id=primary.entity_id,
                    target_id=ip_ent.entity_id,
                    rel_type="RESOLVES_TO",
                    kind="observed",
                    evidence_ref=ref,
                    source_subsystem="M8",
                    confidence="CONFIRMED",
                    observed_at=m8.dns.retrieved_at,
                    explanation=f"DNS lookup observed {primary.display_value} resolving to {ip_ent.display_value}.",
                )
                ip_to_domains[ip_ent.entity_id].append(primary.entity_id)
                _add_correlation(
                    rule_id="M13-CORR-M8-DNS",
                    sources=[primary.entity_id],
                    targets=[ip_ent.entity_id],
                    evidence=f"M8 DNS record observed resolution in scan {m8.scan_id}.",
                    confidence="CONFIRMED",
                    explanation="Domain DNS lookup resolved directly to the observed IP address.",
                    timestamps=[m8.dns.retrieved_at.isoformat()],
                )

        # IP Intelligence -> ASN & Org (preserving infrastructure-vs-ownership disclaimer)
        for ip_info in m8.ip_intelligence:
            try:
                ip_obj = ipaddress.ip_address(ip_info.ip_address)
            except ValueError:
                continue
            ip_ent = _upsert_entity(
                entity_type="ipv4" if ip_obj.version == 4 else "ipv6",
                raw_value=str(ip_obj),
                observed_at=ip_info.retrieved_at,
                source_ref=ref,
                confidence="HIGH",
                metadata={"country": ip_info.country, "prefix": ip_info.network_prefix},
            )
            if ip_ent is None:
                continue
            _add_evidence(
                entity_id=ip_ent.entity_id,
                ev_type="ip_intelligence",
                subsystem="M8",
                record_ref=ref,
                observed_at=ip_info.retrieved_at,
                confidence="HIGH",
                summary=f"IP metadata for {ip_ent.display_value}: ASN={ip_info.asn or 'N/A'}, Org={ip_info.as_org or 'N/A'}.",
                payload={"asn": ip_info.asn, "as_org": ip_info.as_org, "country": ip_info.country},
            )
            if ip_info.asn:
                asn_ent = _upsert_entity(
                    entity_type="asn",
                    raw_value=ip_info.asn,
                    observed_at=ip_info.retrieved_at,
                    source_ref=ref,
                    confidence="HIGH",
                )
                if asn_ent is not None:
                    _add_rel(
                        source_id=ip_ent.entity_id,
                        target_id=asn_ent.entity_id,
                        rel_type="HOSTED_ON",
                        kind="observed",
                        evidence_ref=ref,
                        source_subsystem="M8",
                        confidence="HIGH",
                        observed_at=ip_info.retrieved_at,
                        explanation=f"IP address {ip_ent.display_value} is announced under {asn_ent.display_value}.",
                    )
                    org_name = ip_info.as_org or ip_info.isp_org
                    if org_name:
                        org_ent = _upsert_entity(
                            entity_type="organization",
                            raw_value=org_name,
                            observed_at=ip_info.retrieved_at,
                            source_ref=ref,
                            confidence="MEDIUM",
                            metadata={"note": "Network/hosting operator metadata; does not establish tenant ownership."},
                        )
                        if org_ent is not None:
                            _add_rel(
                                source_id=asn_ent.entity_id,
                                target_id=org_ent.entity_id,
                                rel_type="ASSOCIATED_WITH_ORGANIZATION",
                                kind="observed",
                                evidence_ref=ref,
                                source_subsystem="M8",
                                confidence="HIGH",
                                observed_at=ip_info.retrieved_at,
                                explanation=f"{asn_ent.display_value} registry entry lists hosting/network operator {org_ent.display_value}.",
                            )
                            _add_correlation(
                                rule_id="M13-CORR-M8-ASN",
                                sources=[ip_ent.entity_id, asn_ent.entity_id],
                                targets=[org_ent.entity_id],
                                evidence=f"M8 RDAP/IP lookup linked {ip_ent.display_value} -> {asn_ent.display_value} -> {org_ent.display_value}.",
                                confidence="HIGH",
                                explanation="ASN registry links the IP prefix to network operator organization (hosting metadata only).",
                                timestamps=[ip_info.retrieved_at.isoformat()],
                            )

        # TLS Certificate & SAN references
        if m8.tls.authorized and m8.tls.fingerprint_sha256:
            cert_ent = _upsert_entity(
                entity_type="certificate",
                raw_value=m8.tls.fingerprint_sha256,
                observed_at=m8.tls.retrieved_at,
                source_ref=ref,
                confidence="CONFIRMED",
                metadata={
                    "subject": m8.tls.subject,
                    "issuer": m8.tls.issuer,
                    "expired": m8.tls.expired,
                    "hostname_mismatch": m8.tls.hostname_mismatch,
                },
            )
            if cert_ent is not None:
                _add_rel(
                    source_id=primary.entity_id,
                    target_id=cert_ent.entity_id,
                    rel_type="HAS_CERTIFICATE",
                    kind="observed",
                    evidence_ref=ref,
                    source_subsystem="M8",
                    confidence="CONFIRMED",
                    observed_at=m8.tls.retrieved_at,
                    explanation=f"TLS handshake with {primary.display_value} presented certificate {cert_ent.display_value}.",
                )
                _add_evidence(
                    entity_id=cert_ent.entity_id,
                    ev_type="certificate_observation",
                    subsystem="M8",
                    record_ref=ref,
                    observed_at=m8.tls.retrieved_at,
                    confidence="CONFIRMED",
                    summary=f"TLS cert {cert_ent.display_value} (issuer={m8.tls.issuer or 'N/A'}, SANs={len(m8.tls.san_names)}).",
                    payload={"fingerprint": m8.tls.fingerprint_sha256, "san_names": m8.tls.san_names[:20]},
                )
                _add_timeline(
                    entity_id=cert_ent.entity_id,
                    ev_type="certificate_observation",
                    subsystem="M8",
                    evidence_ref=ref,
                    event_time=m8.tls.retrieved_at,
                    summary=f"Certificate {cert_ent.display_value} observed on {primary.display_value}.",
                )
                for san in m8.tls.san_names[:25]:
                    cleaned_san = san.lstrip("*.").strip()
                    try:
                        norm_san = normalize_hostname(cleaned_san)
                    except ValueError:
                        continue
                    san_ent = _upsert_entity(
                        entity_type="subdomain" if norm_san != primary.normalized_value and norm_san.endswith(f".{primary.normalized_value}") else "domain",
                        raw_value=norm_san,
                        observed_at=m8.tls.retrieved_at,
                        source_ref=ref,
                        confidence="HIGH",
                    )
                    if san_ent is not None:
                        _add_rel(
                            source_id=cert_ent.entity_id,
                            target_id=san_ent.entity_id,
                            rel_type="CERTIFICATE_REFERENCES",
                            kind="observed",
                            evidence_ref=ref,
                            source_subsystem="M8",
                            confidence="HIGH",
                            observed_at=m8.tls.retrieved_at,
                            explanation="Domain appears in certificate Subject Alternative Name (SAN) extension; shared CDN certificates do not prove common ownership.",
                        )
                        _add_correlation(
                            rule_id="M13-CORR-M8-TLS-SAN",
                            sources=[cert_ent.entity_id],
                            targets=[san_ent.entity_id],
                            evidence=f"TLS certificate SAN included {san_ent.display_value}.",
                            confidence="HIGH",
                            explanation="Certificate SAN extension explicitly lists this hostname (shared certs do not prove common ownership).",
                            timestamps=[m8.tls.retrieved_at.isoformat()],
                        )

    # Shared IP correlation across separate domains (strictly inferred, never ownership!)
    for ip_id, dom_ids in ip_to_domains.items():
        uniq_doms = sorted(set(dom_ids))
        if len(uniq_doms) >= 2:
            for idx in range(len(uniq_doms) - 1):
                d1, d2 = uniq_doms[idx], uniq_doms[idx + 1]
                _add_rel(
                    source_id=d1,
                    target_id=d2,
                    rel_type="SHARES_INFRASTRUCTURE",
                    kind="inferred",
                    evidence_ref=f"shared:{ip_id}",
                    source_subsystem="M13",
                    confidence="LOW",
                    observed_at=ingested_at,
                    explanation=f"Both domains resolved to {ip_id}; shared hosting/CDN infrastructure does not prove common ownership.",
                )
                _add_correlation(
                    rule_id="M13-CORR-M8-SHARED-INFRA",
                    sources=[d1, ip_id],
                    targets=[d2],
                    evidence=f"Domains resolved to shared IP {ip_id}.",
                    confidence="LOW",
                    explanation="Inferred shared infrastructure indicator only; shared IP does not establish common domain ownership.",
                    timestamps=[ingested_at.isoformat()],
                )

    # ------------------------------------------------------------------
    # M9: Subdomain & URL Discovery
    # ------------------------------------------------------------------
    for m9 in m9_reports:
        ref = f"m9:{m9.discovery_id}"
        root_ent = _upsert_entity(
            entity_type="domain",
            raw_value=m9.root_domain,
            observed_at=m9.completed_at,
            source_ref=ref,
            confidence="CONFIRMED",
        )
        if root_ent is None:
            continue
        _add_evidence(
            entity_id=root_ent.entity_id,
            ev_type="discovery_result",
            subsystem="M9",
            record_ref=ref,
            observed_at=m9.completed_at,
            confidence="HIGH",
            summary=f"M9 discovered {m9.subdomain_count} subdomains, {m9.url_count} URLs, {m9.endpoint_count} endpoints.",
            payload={"discovery_id": m9.discovery_id, "subdomain_count": m9.subdomain_count, "url_count": m9.url_count},
        )
        for sub in m9.subdomains[:100]:
            sub_ent = _upsert_entity(
                entity_type="subdomain",
                raw_value=sub.hostname,
                observed_at=sub.last_seen or m9.completed_at,
                source_ref=ref,
                confidence="HIGH" if sub.confidence == "HIGH" else "MEDIUM",
                metadata={"sources": sub.sources},
            )
            if sub_ent is None:
                continue
            _add_rel(
                source_id=root_ent.entity_id,
                target_id=sub_ent.entity_id,
                rel_type="HAS_SUBDOMAIN",
                kind="observed",
                evidence_ref=ref,
                source_subsystem="M9",
                confidence="HIGH" if sub.confidence == "HIGH" else "MEDIUM",
                observed_at=sub.last_seen or m9.completed_at,
                explanation=f"M9 passive discovery observed subdomain {sub.hostname} via {', '.join(sub.sources) or 'CT/DNS'}.",
            )
            _add_timeline(
                entity_id=sub_ent.entity_id,
                ev_type="subdomain_discovered",
                subsystem="M9",
                evidence_ref=ref,
                event_time=sub.first_seen or m9.completed_at,
                summary=f"Discovered subdomain {sub.hostname}.",
            )
            for ip_s in (sub.resolved_ipv4 + sub.resolved_ipv6)[:5]:
                try:
                    ip_o = ipaddress.ip_address(ip_s)
                except ValueError:
                    continue
                ip_ent = _upsert_entity(
                    entity_type="ipv4" if ip_o.version == 4 else "ipv6",
                    raw_value=str(ip_o),
                    observed_at=m9.completed_at,
                    source_ref=ref,
                    confidence="HIGH",
                )
                if ip_ent is not None:
                    _add_rel(
                        source_id=sub_ent.entity_id,
                        target_id=ip_ent.entity_id,
                        rel_type="RESOLVES_TO",
                        kind="observed",
                        evidence_ref=ref,
                        source_subsystem="M9",
                        confidence="HIGH",
                        observed_at=m9.completed_at,
                        explanation=f"M9 resolved {sub_ent.display_value} to {ip_ent.display_value}.",
                    )

        for asset in (m9.public_urls + m9.api_endpoints + m9.interesting_paths)[:120]:
            url_ent = _upsert_entity(
                entity_type="url",
                raw_value=asset.value,
                observed_at=asset.discovered_at,
                source_ref=ref,
                confidence="HIGH" if asset.confidence == "HIGH" else "MEDIUM",
                metadata={"asset_type": asset.asset_type, "http_status": asset.http_status},
            )
            if url_ent is None:
                continue
            m9_urls_by_id[url_ent.entity_id] = (url_ent, ref, asset.discovered_at)
            host_parent = root_ent
            if asset.hostname:
                cand_sub = _upsert_entity(
                    entity_type="subdomain" if asset.hostname != m9.root_domain else "domain",
                    raw_value=asset.hostname,
                    observed_at=asset.discovered_at,
                    source_ref=ref,
                    confidence="MEDIUM",
                )
                if cand_sub is not None:
                    host_parent = cand_sub
            _add_rel(
                source_id=host_parent.entity_id,
                target_id=url_ent.entity_id,
                rel_type="REFERENCES_URL",
                kind="observed",
                evidence_ref=ref,
                source_subsystem="M9",
                confidence="HIGH" if asset.confidence == "HIGH" else "MEDIUM",
                observed_at=asset.discovered_at,
                explanation=f"M9 observed {asset.asset_type} on {host_parent.display_value}.",
            )

    # ------------------------------------------------------------------
    # M10: Vulnerability Intelligence
    # ------------------------------------------------------------------
    for m10 in m10_reports:
        ref = f"m10:{m10.assessment_id}"
        target_ent: NormalizedEntity | None = None
        try:
            ip_o = ipaddress.ip_address(m10.target)
            target_ent = _upsert_entity(
                entity_type="ipv4" if ip_o.version == 4 else "ipv6",
                raw_value=str(ip_o),
                observed_at=m10.completed_at,
                source_ref=ref,
                confidence="HIGH",
            )
        except ValueError:
            target_ent = _upsert_entity(
                entity_type="domain",
                raw_value=m10.target,
                observed_at=m10.completed_at,
                source_ref=ref,
                confidence="HIGH",
            )

        for obs in m10.software_observations:
            tech_ent = _upsert_entity(
                entity_type="technology",
                raw_value=obs.product,
                observed_at=m10.completed_at,
                source_ref=ref,
                confidence="MEDIUM" if obs.version else "LOW",
                metadata={"version": obs.version, "evidence_source": obs.evidence_source},
            )
            if tech_ent is not None and target_ent is not None:
                _add_rel(
                    source_id=target_ent.entity_id,
                    target_id=tech_ent.entity_id,
                    rel_type="USES_TECHNOLOGY",
                    kind="observed" if obs.version else "inferred",
                    evidence_ref=ref,
                    source_subsystem="M10",
                    confidence="HIGH" if obs.version else "LOW",
                    observed_at=m10.completed_at,
                    explanation=obs.evidence_detail or f"Software observation from {obs.evidence_source}.",
                )

        for vf in m10.findings:
            conf = _map_m10_confidence(vf.match_confidence)
            cve_ent = _upsert_entity(
                entity_type="cve",
                raw_value=vf.cve.cve_id,
                observed_at=m10.completed_at,
                source_ref=ref,
                confidence=conf,
                metadata={
                    "cvss_score": vf.cve.cvss.score,
                    "cvss_severity": vf.cve.cvss.severity,
                    "epss_score": vf.cve.epss.epss_score,
                    "kev_listed": vf.cve.kev.listed,
                    "delta_priority_score": vf.priority.delta_priority_score,
                },
            )
            if cve_ent is None:
                continue
            _add_evidence(
                entity_id=cve_ent.entity_id,
                ev_type="cve_finding",
                subsystem="M10",
                record_ref=ref,
                observed_at=m10.completed_at,
                confidence=conf,
                summary=f"{vf.cve.cve_id} matched to {vf.software.product} ({vf.match_confidence}, KEV={vf.cve.kev.listed}).",
                payload={"cve_id": vf.cve.cve_id, "cvss": vf.cve.cvss.score, "kev": vf.cve.kev.listed},
            )
            _add_timeline(
                entity_id=cve_ent.entity_id,
                ev_type="cve_matched",
                subsystem="M10",
                evidence_ref=ref,
                event_time=m10.completed_at,
                summary=f"M10 correlated {vf.cve.cve_id} ({vf.match_confidence}) for {vf.software.product}.",
            )
            if target_ent is not None:
                _add_rel(
                    source_id=target_ent.entity_id,
                    target_id=cve_ent.entity_id,
                    rel_type="AFFECTED_BY_CVE",
                    kind="observed" if conf == "CONFIRMED" else "inferred",
                    evidence_ref=ref,
                    source_subsystem="M10",
                    confidence=conf,
                    observed_at=m10.completed_at,
                    explanation=vf.match_reason,
                )
                _add_correlation(
                    rule_id="M13-CORR-M10-CVE",
                    sources=[target_ent.entity_id],
                    targets=[cve_ent.entity_id],
                    evidence=vf.match_reason,
                    confidence=conf,
                    explanation="M10 software correlation linked asset observation to CVE record.",
                    timestamps=[m10.completed_at.isoformat()],
                )

    # ------------------------------------------------------------------
    # M11: GitHub Repository Scanner
    # ------------------------------------------------------------------
    for m11 in m11_reports:
        ref = f"m11:{m11.scan_id}"
        repo_ent = _upsert_entity(
            entity_type="repository",
            raw_value=m11.full_name,
            observed_at=m11.completed_at,
            source_ref=ref,
            confidence="CONFIRMED",
            metadata={"risk_score": m11.risk_summary.risk_score, "risk_category": m11.risk_summary.risk_category.value},
        )
        if repo_ent is None:
            continue
        _add_alias(repo_ent.entity_id, m11.canonical_url, "M11", ref, "CONFIRMED", m11.completed_at)
        _add_evidence(
            entity_id=repo_ent.entity_id,
            ev_type="repository_finding",
            subsystem="M11",
            record_ref=ref,
            observed_at=m11.completed_at,
            confidence="HIGH",
            summary=f"M11 repository scan of {m11.full_name}: {len(m11.findings)} static findings, {len(m11.secret_summary)} masked secrets.",
            payload={"scan_id": m11.scan_id, "risk_score": m11.risk_summary.risk_score},
        )
        if m11.metadata and m11.metadata.html_url:
            # Check cross-milestone match with M9 discovered URLs
            for url_id, (url_ent, _m9_ref, _ts) in m9_urls_by_id.items():
                if m11.metadata.description and url_ent.normalized_value in m11.metadata.description:
                    _add_rel(
                        source_id=repo_ent.entity_id,
                        target_id=url_id,
                        rel_type="REFERENCES_URL",
                        kind="observed",
                        evidence_ref=ref,
                        source_subsystem="M11",
                        confidence="HIGH",
                        observed_at=m11.completed_at,
                        explanation=f"Repository metadata references M9 discovered URL {url_ent.display_value}.",
                    )
                    _add_rel(
                        source_id=url_id,
                        target_id=repo_ent.entity_id,
                        rel_type="DISCOVERED_IN_REPOSITORY",
                        kind="inferred",
                        evidence_ref=f"{ref}|{_m9_ref}",
                        source_subsystem="M13",
                        confidence="MEDIUM",
                        observed_at=ingested_at,
                        explanation="URL observed by M9 matches URL referenced in M11 repository metadata.",
                    )
                    _add_correlation(
                        rule_id="M13-CORR-M9-M11-REPO-URL",
                        sources=[repo_ent.entity_id],
                        targets=[url_id],
                        evidence=f"M9 URL matched string in M11 repository {m11.full_name}.",
                        confidence="HIGH",
                        explanation="Cross-milestone link connecting discovered web asset with repository metadata.",
                        timestamps=[m11.completed_at.isoformat()],
                    )

        for dep_obs in m11.dependencies[:100]:
            pkg_ent = _upsert_entity(
                entity_type="software_package",
                raw_value=dep_obs.package_name,
                observed_at=m11.completed_at,
                source_ref=ref,
                confidence="HIGH",
                ecosystem_hint="python" if dep_obs.ecosystem == "pypi" else dep_obs.ecosystem,
            )
            if pkg_ent is not None:
                _add_rel(
                    source_id=repo_ent.entity_id,
                    target_id=pkg_ent.entity_id,
                    rel_type="DEPENDS_ON",
                    kind="observed",
                    evidence_ref=ref,
                    source_subsystem="M11",
                    confidence="HIGH",
                    observed_at=m11.completed_at,
                    explanation=f"Manifest {dep_obs.manifest_path} declares {dep_obs.package_name}.",
                )

        for sec in m11.secret_summary[:50]:
            fp_tok = sec.secret_fingerprint or _stable_id("sec", f"{sec.file_path}:{sec.line_number}:{sec.rule_id}", 12)
            sec_ent = _upsert_entity(
                entity_type="secret_finding",
                raw_value=f"{sec.rule_id}:{fp_tok}",
                observed_at=sec.analyzed_at,
                source_ref=ref,
                confidence="HIGH" if sec.confidence.value == "HIGH" else "MEDIUM",
                metadata={"masked_evidence": sec.masked_evidence, "file_path": sec.file_path, "line": sec.line_number},
            )
            if sec_ent is not None:
                _add_rel(
                    source_id=repo_ent.entity_id,
                    target_id=sec_ent.entity_id,
                    rel_type="CONTAINS_SECRET",
                    kind="observed",
                    evidence_ref=ref,
                    source_subsystem="M11",
                    confidence="HIGH",
                    observed_at=sec.analyzed_at,
                    explanation=f"Masked secret pattern {sec.rule_id} at {sec.file_path}:{sec.line_number}.",
                )

    # ------------------------------------------------------------------
    # M12: Dependency, CVE, Secret & Supply-Chain Intelligence
    # ------------------------------------------------------------------
    for m12 in m12_reports:
        ref = f"m12:{m12.scan_id}"
        repo_ent = _upsert_entity(
            entity_type="repository",
            raw_value=m12.full_name,
            observed_at=m12.completed_at,
            source_ref=ref,
            confidence="CONFIRMED",
            metadata={"overall_risk_score": m12.risk_summary.overall_risk_score},
        )
        if repo_ent is None:
            continue

        _add_evidence(
            entity_id=repo_ent.entity_id,
            ev_type="dependency_finding",
            subsystem="M12",
            record_ref=ref,
            observed_at=m12.completed_at,
            confidence="HIGH",
            summary=f"M12 scan: {m12.graph_stats.direct_count} direct, {m12.graph_stats.transitive_count} transitive, {len(m12.vulnerabilities)} CVEs.",
            payload={"scan_id": m12.scan_id, "risk_summary": m12.risk_summary.model_dump(mode="json")},
        )

        node_to_entity: dict[str, NormalizedEntity] = {}
        for dnode in m12.nodes[:250]:
            dep_ent = _upsert_entity(
                entity_type="dependency",
                raw_value=dnode.package_name,
                observed_at=m12.completed_at,
                source_ref=ref,
                confidence="HIGH" if dnode.resolved_version else "MEDIUM",
                ecosystem_hint=dnode.ecosystem,
                version_hint=dnode.resolved_version or dnode.declared_version,
                metadata={"classification": dnode.classification, "scope": dnode.scope, "manifest": dnode.source_manifest},
            )
            pkg_ent = _upsert_entity(
                entity_type="software_package",
                raw_value=dnode.package_name,
                observed_at=m12.completed_at,
                source_ref=ref,
                confidence="HIGH",
                ecosystem_hint=dnode.ecosystem,
            )
            if dep_ent is not None:
                node_to_entity[dnode.node_id] = dep_ent
                if dnode.classification == "direct":
                    _add_rel(
                        source_id=repo_ent.entity_id,
                        target_id=dep_ent.entity_id,
                        rel_type="DEPENDS_ON",
                        kind="observed",
                        evidence_ref=ref,
                        source_subsystem="M12",
                        confidence="HIGH",
                        observed_at=m12.completed_at,
                        explanation=f"{dnode.source_manifest} declares direct dependency {dep_ent.display_value}.",
                    )
                if pkg_ent is not None:
                    _add_rel(
                        source_id=dep_ent.entity_id,
                        target_id=pkg_ent.entity_id,
                        rel_type="OBSERVED_WITH",
                        kind="observed",
                        evidence_ref=ref,
                        source_subsystem="M12",
                        confidence="CONFIRMED",
                        observed_at=m12.completed_at,
                        explanation=f"Resolved dependency instance {dep_ent.display_value} belongs to package {pkg_ent.display_value}.",
                    )

        for edge in m12.edges[:400]:
            p_ent = node_to_entity.get(edge.parent_node_id)
            c_ent = node_to_entity.get(edge.child_node_id)
            if p_ent is not None and c_ent is not None:
                _add_rel(
                    source_id=p_ent.entity_id,
                    target_id=c_ent.entity_id,
                    rel_type="DEPENDS_ON",
                    kind="observed",
                    evidence_ref=ref,
                    source_subsystem="M12",
                    confidence="HIGH",
                    observed_at=m12.completed_at,
                    explanation=f"Lockfile {edge.source_manifest} records dependency {p_ent.display_value} -> {c_ent.display_value}.",
                )

        for v in m12.vulnerabilities:
            conf = _map_m10_confidence(v.match_confidence)
            cve_ent = _upsert_entity(
                entity_type="cve",
                raw_value=v.cve_id,
                observed_at=m12.completed_at,
                source_ref=ref,
                confidence=conf,
                metadata={
                    "cvss_score": v.cvss_score,
                    "cvss_severity": v.cvss_severity,
                    "epss_score": v.epss_score,
                    "kev_listed": v.kev_listed,
                    "delta_priority_score": v.delta_priority_score,
                },
            )
            dep_ent = node_to_entity.get(v.node_id)
            if cve_ent is not None and dep_ent is not None:
                _add_rel(
                    source_id=dep_ent.entity_id,
                    target_id=cve_ent.entity_id,
                    rel_type="AFFECTED_BY_CVE",
                    kind="observed" if conf == "CONFIRMED" else "inferred",
                    evidence_ref=ref,
                    source_subsystem="M12",
                    confidence=conf,
                    observed_at=m12.completed_at,
                    explanation=v.match_reason,
                )
                _add_correlation(
                    rule_id="M13-CORR-M12-CVE",
                    sources=[repo_ent.entity_id, dep_ent.entity_id],
                    targets=[cve_ent.entity_id],
                    evidence=v.match_reason,
                    confidence=conf,
                    explanation=f"M12 correlated dependency {dep_ent.display_value} with M10 CVE intelligence.",
                    timestamps=[m12.completed_at.isoformat()],
                )
                _add_timeline(
                    entity_id=cve_ent.entity_id,
                    ev_type="cve_matched",
                    subsystem="M12",
                    evidence_ref=ref,
                    event_time=m12.completed_at,
                    summary=f"{v.cve_id} matched to {dep_ent.display_value} (KEV={v.kev_listed}).",
                )

        for sec in m12.secrets:
            sec_ent = _upsert_entity(
                entity_type="secret_finding",
                raw_value=f"{sec.rule_id}:{sec.hmac_fingerprint}",
                observed_at=sec.first_seen_at,
                source_ref=ref,
                confidence="HIGH" if sec.confidence.value == "HIGH" else "MEDIUM",
                metadata={
                    "provider": sec.provider,
                    "secret_type": sec.secret_type,
                    "masked_evidence": sec.masked_evidence,
                    "hmac_fingerprint": sec.hmac_fingerprint,
                    "file_path": sec.file_path,
                    "line": sec.line_number,
                },
            )
            if sec_ent is not None:
                _add_rel(
                    source_id=repo_ent.entity_id,
                    target_id=sec_ent.entity_id,
                    rel_type="CONTAINS_SECRET",
                    kind="observed",
                    evidence_ref=ref,
                    source_subsystem="M12",
                    confidence="HIGH" if sec.confidence.value == "HIGH" else "MEDIUM",
                    observed_at=sec.first_seen_at,
                    explanation=f"Masked {sec.provider} credential at {sec.file_path}:{sec.line_number}.",
                )
                _add_evidence(
                    entity_id=sec_ent.entity_id,
                    ev_type="secret_finding",
                    subsystem="M12",
                    record_ref=ref,
                    observed_at=sec.first_seen_at,
                    confidence="HIGH" if sec.confidence.value == "HIGH" else "MEDIUM",
                    summary=f"Masked secret {sec.masked_evidence} (hmac:{sec.hmac_fingerprint[:12]}) at {sec.file_path}:{sec.line_number}.",
                    payload={"masked_evidence": sec.masked_evidence, "hmac_fingerprint": sec.hmac_fingerprint, "provider": sec.provider},
                )
                _add_timeline(
                    entity_id=sec_ent.entity_id,
                    ev_type="secret_exposure",
                    subsystem="M12",
                    evidence_ref=ref,
                    event_time=sec.first_seen_at,
                    summary=f"Masked secret exposure ({sec.provider}) observed at {sec.file_path}:{sec.line_number}.",
                )

        for sc in m12.supply_chain_findings:
            _add_evidence(
                entity_id=repo_ent.entity_id,
                ev_type="supply_chain_finding",
                subsystem="M12",
                record_ref=ref,
                observed_at=m12.completed_at,
                confidence="HIGH" if sc.confidence.value == "HIGH" else "MEDIUM",
                summary=f"[{sc.severity}] {sc.title}",
                payload=sc.model_dump(mode="json"),
            )

    # First/last observation timeline records for all resolved entities
    for ent in entities.values():
        _add_timeline(
            entity_id=ent.entity_id,
            ev_type="entity_first_observed",
            subsystem="M13",
            evidence_ref=ent.source_references[0] if ent.source_references else None,
            event_time=ent.first_seen_at,
            summary=f"Entity first observed: {ent.entity_type} {ent.display_value}.",
        )

    return CorrelatedBundle(
        entities=list(entities.values()),
        aliases=list(aliases.values()),
        relationships=list(rels.values()),
        correlations=list(correlations.values()),
        evidence=list(evidence_map.values()),
        timeline=sorted(timeline_map.values(), key=lambda t: t.event_time, reverse=True),
    )


def build_bounded_graph(
    *,
    seed_entity_ids: Sequence[str],
    all_entities: Sequence[NormalizedEntity],
    all_relationships: Sequence[EntityRelationship],
    max_depth: int = 5,
    max_nodes: int = 500,
    max_edges: int = 1500,
    entity_types: Sequence[EntityType] | None = None,
    relationship_types: Sequence[RelationshipType] | None = None,
    min_confidence: CorrelationConfidence | None = None,
    observation_kinds: Sequence[ObservationKind] | None = None,
) -> GraphSnapshot:
    """Traverse entity relationships safely using bounded BFS with cycle and filter guards."""
    ent_by_id = {e.entity_id: e for e in all_entities}
    allowed_etypes = set(entity_types) if entity_types else None
    allowed_rtypes = set(relationship_types) if relationship_types else None
    allowed_kinds = set(observation_kinds) if observation_kinds else None
    min_rank = _CONF_RANK[min_confidence] if min_confidence else 1

    adj: dict[str, list[tuple[str, EntityRelationship]]] = defaultdict(list)
    for rel in all_relationships:
        if rel.validity_status == "retracted":
            continue
        if allowed_rtypes is not None and rel.relationship_type not in allowed_rtypes:
            continue
        if allowed_kinds is not None and rel.observation_kind not in allowed_kinds:
            continue
        if _CONF_RANK[rel.confidence] < min_rank:
            continue
        if rel.source_entity_id in ent_by_id and rel.target_entity_id in ent_by_id:
            adj[rel.source_entity_id].append((rel.target_entity_id, rel))
            adj[rel.target_entity_id].append((rel.source_entity_id, rel))

    selected_nodes: dict[str, NormalizedEntity] = {}
    selected_edges: dict[str, EntityRelationship] = {}
    queue: deque[tuple[str, int]] = deque()
    visited_depth: dict[str, int] = {}
    cycles_detected = 0
    depth_reached = 0
    truncated = False
    reasons: list[str] = []

    for sid in seed_entity_ids:
        ent = ent_by_id.get(sid)
        if ent is None:
            continue
        if allowed_etypes is not None and ent.entity_type not in allowed_etypes:
            continue
        if len(selected_nodes) >= max_nodes:
            truncated = True
            reasons.append(f"Graph node cap reached (max_nodes={max_nodes}).")
            break
        selected_nodes[sid] = ent
        visited_depth[sid] = 0
        queue.append((sid, 0))

    while queue:
        curr_id, depth = queue.popleft()
        depth_reached = max(depth_reached, depth)
        if depth >= max_depth:
            if adj.get(curr_id):
                truncated = True
                note = f"Graph traversal stopped at max_depth={max_depth}."
                if note not in reasons:
                    reasons.append(note)
            continue

        for neighbor_id, rel in adj.get(curr_id, []):
            neighbor_ent = ent_by_id.get(neighbor_id)
            if neighbor_ent is None:
                continue
            if allowed_etypes is not None and neighbor_ent.entity_type not in allowed_etypes:
                continue

            if neighbor_id in visited_depth:
                # Track cycles / alternate paths cleanly without re-expanding
                if rel.relationship_id not in selected_edges:
                    if len(selected_edges) < max_edges:
                        selected_edges[rel.relationship_id] = rel
                    else:
                        truncated = True
                cycles_detected += 1
                continue

            if len(selected_nodes) >= max_nodes:
                truncated = True
                note = f"Graph node cap reached (max_nodes={max_nodes})."
                if note not in reasons:
                    reasons.append(note)
                continue
            if len(selected_edges) >= max_edges:
                truncated = True
                note = f"Graph edge cap reached (max_edges={max_edges})."
                if note not in reasons:
                    reasons.append(note)
                continue

            selected_nodes[neighbor_id] = neighbor_ent
            selected_edges[rel.relationship_id] = rel
            visited_depth[neighbor_id] = depth + 1
            depth_reached = max(depth_reached, depth + 1)
            queue.append((neighbor_id, depth + 1))

    return GraphSnapshot(
        seed_entity_ids=[s for s in seed_entity_ids if s in selected_nodes],
        nodes=list(selected_nodes.values()),
        edges=list(selected_edges.values()),
        max_depth=max_depth,
        max_nodes=max_nodes,
        max_edges=max_edges,
        depth_reached=depth_reached,
        cycles_detected=cycles_detected,
        truncated=truncated,
        truncation_reasons=reasons,
    )

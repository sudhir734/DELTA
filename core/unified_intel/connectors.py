from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from core.dependency_intel.models import DependencyIntelReport
from core.discovery.models import DiscoveryReport
from core.domain_intel.models import DomainIntelReport
from core.repo_scanner.models import RepoScanReport
from core.unified_intel.models import NormalizedEntity
from core.vulnerabilities.models import VulnerabilityAssessmentReport
from database.connection import Database

logger = logging.getLogger(__name__)


@dataclass
class SubsystemIntelBundle:
    m8_reports: list[DomainIntelReport] = field(default_factory=list)
    m9_reports: list[DiscoveryReport] = field(default_factory=list)
    m10_reports: list[VulnerabilityAssessmentReport] = field(default_factory=list)
    m11_reports: list[RepoScanReport] = field(default_factory=list)
    m12_reports: list[DependencyIntelReport] = field(default_factory=list)


class TenantIntelConnector:
    """Safely retrieves persisted tenant-owned M8-M12 intelligence records for M13 correlation."""

    def __init__(self, database: Database) -> None:
        self._database = database

    @staticmethod
    def _decode_json(raw: Any) -> dict[str, Any] | None:
        if raw is None:
            return None
        try:
            loaded = json.loads(raw)
        except (TypeError, ValueError):
            return None
        return loaded if isinstance(loaded, dict) else None

    def collect_for_entities(
        self,
        *,
        entities: Sequence[NormalizedEntity],
        telegram_user_id: int | None = None,
        api_identity: str | None = None,
    ) -> SubsystemIntelBundle:
        bundle = SubsystemIntelBundle()
        if (telegram_user_id is None and api_identity is None) or (
            telegram_user_id is not None and api_identity is not None
        ):
            return bundle

        domains_ips: set[str] = set()
        repos: set[str] = set()
        for ent in entities:
            if ent.entity_type in {"domain", "subdomain", "ipv4", "ipv6"}:
                domains_ips.add(ent.normalized_value.lower())
            elif ent.entity_type == "url":
                # Extract hostname cleanly
                host = ent.normalized_value.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
                if host:
                    domains_ips.add(host.lower())
            elif ent.entity_type == "repository":
                repos.add(ent.normalized_value.lower())

        owner_col = "api_identity" if api_identity is not None else "telegram_user_id"
        owner_val: Any = api_identity if api_identity is not None else telegram_user_id

        with self._database.connection() as conn:
            # M8 domain_intel_reports (joined to scans for tenant isolation)
            if domains_ips:
                placeholders = ",".join("?" for _ in domains_ips)
                rows_m8 = conn.execute(
                    f"""
                    SELECT d.intel_payload
                    FROM domain_intel_reports d
                    INNER JOIN scans s ON s.id = d.scan_id
                    WHERE s.{owner_col} = ? AND LOWER(d.normalized_target) IN ({placeholders})
                    ORDER BY d.created_at DESC
                    LIMIT 20
                    """,
                    (owner_val, *domains_ips),
                ).fetchall()
                seen_m8: set[str] = set()
                for row in rows_m8:
                    payload = self._decode_json(row["intel_payload"])
                    if payload:
                        try:
                            rep = DomainIntelReport.model_validate(payload)
                            if rep.scan_id not in seen_m8:
                                seen_m8.add(rep.scan_id)
                                bundle.m8_reports.append(rep)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("Skipped malformed M8 record (%s).", type(exc).__name__)

                # M9 discovery_scans
                rows_m9 = conn.execute(
                    f"""
                    SELECT report_json
                    FROM discovery_scans
                    WHERE {owner_col} = ? AND LOWER(root_domain) IN ({placeholders})
                    ORDER BY created_at DESC
                    LIMIT 20
                    """,
                    (owner_val, *domains_ips),
                ).fetchall()
                seen_m9: set[str] = set()
                for row in rows_m9:
                    payload = self._decode_json(row["report_json"])
                    if payload:
                        try:
                            rep = DiscoveryReport.model_validate(payload)
                            if rep.discovery_id not in seen_m9:
                                seen_m9.add(rep.discovery_id)
                                bundle.m9_reports.append(rep)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("Skipped malformed M9 record (%s).", type(exc).__name__)

                # M10 vulnerability_assessments
                rows_m10 = conn.execute(
                    f"""
                    SELECT report_json
                    FROM vulnerability_assessments
                    WHERE {owner_col} = ? AND LOWER(target) IN ({placeholders})
                    ORDER BY created_at DESC
                    LIMIT 20
                    """,
                    (owner_val, *domains_ips),
                ).fetchall()
                seen_m10: set[str] = set()
                for row in rows_m10:
                    payload = self._decode_json(row["report_json"])
                    if payload:
                        try:
                            rep = VulnerabilityAssessmentReport.model_validate(payload)
                            if rep.assessment_id not in seen_m10:
                                seen_m10.add(rep.assessment_id)
                                bundle.m10_reports.append(rep)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("Skipped malformed M10 record (%s).", type(exc).__name__)

            # M11 repo_scans + M12 dependency_scans
            if repos:
                r_placeholders = ",".join("?" for _ in repos)
                rows_m11 = conn.execute(
                    f"""
                    SELECT report_json
                    FROM repo_scans
                    WHERE {owner_col} = ? AND LOWER(full_name) IN ({r_placeholders})
                    ORDER BY created_at DESC
                    LIMIT 20
                    """,
                    (owner_val, *repos),
                ).fetchall()
                seen_m11: set[str] = set()
                for row in rows_m11:
                    payload = self._decode_json(row["report_json"])
                    if payload:
                        try:
                            rep = RepoScanReport.model_validate(payload)
                            if rep.scan_id not in seen_m11:
                                seen_m11.add(rep.scan_id)
                                bundle.m11_reports.append(rep)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("Skipped malformed M11 record (%s).", type(exc).__name__)

                rows_m12 = conn.execute(
                    f"""
                    SELECT report_json
                    FROM dependency_scans
                    WHERE {owner_col} = ? AND LOWER(full_name) IN ({r_placeholders})
                    ORDER BY created_at DESC
                    LIMIT 20
                    """,
                    (owner_val, *repos),
                ).fetchall()
                seen_m12: set[str] = set()
                for row in rows_m12:
                    payload = self._decode_json(row["report_json"])
                    if payload:
                        try:
                            rep = DependencyIntelReport.model_validate(payload)
                            if rep.scan_id not in seen_m12:
                                seen_m12.add(rep.scan_id)
                                bundle.m12_reports.append(rep)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning("Skipped malformed M12 record (%s).", type(exc).__name__)

        return bundle

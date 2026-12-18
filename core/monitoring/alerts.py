from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from core.monitoring.models import (
    AlertSeverity,
    AssetImportance,
    MonitoringAlert,
    ThreatDetection,
)
from core.unified_intel.entities import sanitize_text_for_secrets

_SEV_SCORE: dict[AlertSeverity, int] = {
    "INFORMATIONAL": 15,
    "LOW": 30,
    "MEDIUM": 55,
    "HIGH": 75,
    "CRITICAL": 92,
}
_SEV_RANK: dict[AlertSeverity, int] = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
_IMPORTANCE_BONUS: dict[AssetImportance, int] = {
    "low": 0,
    "medium": 3,
    "high": 6,
    "critical": 8,
}


def meets_alert_threshold(severity: AlertSeverity, threshold: AlertSeverity) -> bool:
    return _SEV_RANK.get(severity, 0) >= _SEV_RANK.get(threshold, 0)


def compute_alert_priority(
    *,
    severity: AlertSeverity,
    confidence: str,
    importance: AssetImportance,
    is_kev: bool = False,
) -> int:
    base = _SEV_SCORE.get(severity, 40)
    bonus = _IMPORTANCE_BONUS.get(importance, 3)
    if confidence in {"CONFIRMED", "HIGH"}:
        bonus += 3
    if is_kev:
        bonus += 5
    return max(0, min(100, base + bonus))


def evaluate_alert_for_detection(
    *,
    detection: ThreatDetection,
    importance: AssetImportance,
    alert_threshold: AlertSeverity,
    cooldown_minutes: int,
    existing_matching_alert: MonitoringAlert | None,
    now: datetime | None = None,
) -> tuple[MonitoringAlert | None, bool, str]:
    """Create a new alert or deduplicate/escalate existing active alert respecting cooldown rules.

    Returns (alert, should_notify, disposition_reason).
    Materially different CRITICAL findings NEVER get suppressed merely due to cooldown.
    """
    ts = (now or datetime.now(UTC)).astimezone(UTC)
    if not meets_alert_threshold(detection.severity, alert_threshold):
        return None, False, "below_profile_threshold"

    is_kev = any(
        isinstance(ev, dict) and bool(ev.get("kev_cves"))
        for ev in detection.evidence
    )
    priority = compute_alert_priority(
        severity=detection.severity,
        confidence=detection.confidence,
        importance=importance,
        is_kev=is_kev,
    )
    ev_refs = [
        str(ev.get("ref") or ev.get("source") or detection.detection_id)[:128]
        for ev in detection.evidence
        if isinstance(ev, dict)
    ] or [detection.detection_id]

    clean_desc = sanitize_text_for_secrets(detection.explanation)[:1000]
    clean_title = sanitize_text_for_secrets(detection.title)[:256]

    if existing_matching_alert is not None and existing_matching_alert.status in {
        "OPEN",
        "ACKNOWLEDGED",
        "ESCALATED",
    }:
        prev_rank = _SEV_RANK.get(existing_matching_alert.severity, 0)
        new_rank = _SEV_RANK.get(detection.severity, 0)
        escalated_to_critical = (
            detection.severity == "CRITICAL"
            and (
                prev_rank < _SEV_RANK["CRITICAL"]
                or clean_desc != existing_matching_alert.description
            )
        )
        in_cooldown = (
            existing_matching_alert.cooldown_until is not None
            and ts < existing_matching_alert.cooldown_until
        )

        # Critical escalation bypasses cooldown suppression cleanly
        if escalated_to_critical or not in_cooldown or new_rank > prev_rank:
            updated = existing_matching_alert.model_copy(
                update={
                    "detection_id": detection.detection_id,
                    "severity": detection.severity,
                    "priority_score": max(existing_matching_alert.priority_score, priority),
                    "status": "ESCALATED" if new_rank > prev_rank else existing_matching_alert.status,
                    "description": clean_desc,
                    "evidence_refs": sorted(set(existing_matching_alert.evidence_refs + ev_refs))[:20],
                    "occurrence_count": existing_matching_alert.occurrence_count + 1,
                    "cooldown_until": ts + timedelta(minutes=max(1, cooldown_minutes)),
                    "updated_at": ts,
                }
            )
            return updated, True, "escalated" if escalated_to_critical else "cooldown_elapsed_realert"

        # Deduplicated within cooldown window
        suppressed = existing_matching_alert.model_copy(
            update={
                "occurrence_count": existing_matching_alert.occurrence_count + 1,
                "evidence_refs": sorted(set(existing_matching_alert.evidence_refs + ev_refs))[:20],
                "updated_at": ts,
            }
        )
        return suppressed, False, "deduplicated_in_cooldown"

    created = MonitoringAlert(
        alert_id=f"alrt-{uuid4().hex[:16]}",
        tenant_scope=detection.tenant_scope,
        asset_id=detection.asset_id,
        detection_id=detection.detection_id,
        dedup_key=detection.dedup_key,
        severity=detection.severity,
        priority_score=priority,
        status="OPEN",
        title=clean_title,
        description=clean_desc,
        evidence_refs=ev_refs[:20],
        recommended_action=detection.recommended_action[:500],
        occurrence_count=1,
        cooldown_until=ts + timedelta(minutes=max(1, cooldown_minutes)),
        delivery_status="pending",
        investigation_id=None,
        acknowledged_by=None,
        acknowledged_at=None,
        resolved_at=None,
        created_at=ts,
        updated_at=ts,
    )
    return created, True, "new_alert"

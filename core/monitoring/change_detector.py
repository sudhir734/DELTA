from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from core.monitoring.models import (
    AlertSeverity,
    AssetChange,
    BaselineSnapshot,
    CorrelationConfidence,
)


def _make_change(
    *,
    asset_id: str,
    tenant_scope: str,
    execution_id: str | None,
    from_ver: int,
    to_ver: int,
    change_type: str,
    subsystem: str,
    evidence_ref: str,
    prev_summary: str,
    new_summary: str,
    severity: AlertSeverity,
    confidence: CorrelationConfidence,
    detected_at: datetime,
) -> AssetChange:
    return AssetChange(
        change_id=f"chg-{uuid4().hex[:16]}",
        tenant_scope=tenant_scope,
        asset_id=asset_id,
        execution_id=execution_id,
        baseline_from_version=from_ver,
        baseline_to_version=to_ver,
        change_type=change_type,
        source_subsystem=subsystem,
        evidence_ref=evidence_ref,
        previous_summary=prev_summary[:500],
        new_summary=new_summary[:500],
        confidence=confidence,
        severity=severity,
        change_status="NEW",
        first_observed_at=detected_at,
        detected_at=detected_at,
    )


def detect_baseline_changes(
    *,
    asset_id: str,
    tenant_scope: str,
    execution_id: str | None,
    prev_snapshot: BaselineSnapshot,
    curr_snapshot: BaselineSnapshot,
    prev_version: int,
    curr_version: int,
    source_refs: dict[str, str],
    epss_spike_threshold: float = 0.25,
    detected_at: datetime | None = None,
) -> list[AssetChange]:
    """Deterministically diff two baselines; missing/failed subsystems never report removals."""
    now = (detected_at or datetime.now(UTC)).astimezone(UTC)
    prev_subs = set(prev_snapshot.available_subsystems)
    curr_subs = set(curr_snapshot.available_subsystems)
    changes: list[AssetChange] = []

    def add(
        change_type: str,
        subsystem: str,
        prev_s: str,
        new_s: str,
        severity: AlertSeverity,
        confidence: CorrelationConfidence = "HIGH",
    ) -> None:
        changes.append(
            _make_change(
                asset_id=asset_id,
                tenant_scope=tenant_scope,
                execution_id=execution_id,
                from_ver=prev_version,
                to_ver=curr_version,
                change_type=change_type,
                subsystem=subsystem,
                evidence_ref=source_refs.get(subsystem, f"{subsystem.lower()}:baseline:{curr_version}"),
                prev_summary=prev_s,
                new_summary=new_s,
                severity=severity,
                confidence=confidence,
                detected_at=now,
            )
        )

    # 1. M8 Infrastructure changes (only when M8 actually succeeded in BOTH baselines)
    if "M8" in prev_subs and "M8" in curr_subs:
        for rtype, ctype, sev in (
            ("A", "dns_a_changed", "MEDIUM"),
            ("AAAA", "dns_aaaa_changed", "MEDIUM"),
            ("MX", "dns_mx_changed", "MEDIUM"),
            ("NS", "dns_ns_changed", "HIGH"),
            ("TXT", "dns_txt_changed", "LOW"),
            ("CNAME", "dns_cname_changed", "MEDIUM"),
        ):
            old_vals = sorted(prev_snapshot.dns_records.get(rtype, []))
            new_vals = sorted(curr_snapshot.dns_records.get(rtype, []))
            if old_vals != new_vals and (old_vals or new_vals):
                add(
                    ctype,
                    "M8",
                    ", ".join(old_vals[:5]) or "none",
                    ", ".join(new_vals[:5]) or "none",
                    sev,  # type: ignore[arg-type]
                )

        if sorted(prev_snapshot.resolved_ips) != sorted(curr_snapshot.resolved_ips):
            add(
                "ip_resolution_changed",
                "M8",
                ", ".join(prev_snapshot.resolved_ips[:5]) or "none",
                ", ".join(curr_snapshot.resolved_ips[:5]) or "none",
                "MEDIUM",
            )
        if sorted(prev_snapshot.asns) != sorted(curr_snapshot.asns):
            add(
                "asn_changed",
                "M8",
                ", ".join(prev_snapshot.asns[:5]) or "none",
                ", ".join(curr_snapshot.asns[:5]) or "none",
                "HIGH",
            )
        if (
            prev_snapshot.certificate_fingerprint
            and curr_snapshot.certificate_fingerprint
            and prev_snapshot.certificate_fingerprint != curr_snapshot.certificate_fingerprint
        ):
            add(
                "tls_cert_changed",
                "M8",
                prev_snapshot.certificate_fingerprint[:24],
                curr_snapshot.certificate_fingerprint[:24],
                "MEDIUM",
            )
        if (
            prev_snapshot.certificate_issuer
            and curr_snapshot.certificate_issuer
            and prev_snapshot.certificate_issuer != curr_snapshot.certificate_issuer
        ):
            add(
                "tls_issuer_changed",
                "M8",
                prev_snapshot.certificate_issuer,
                curr_snapshot.certificate_issuer,
                "LOW",
            )
        if (
            prev_snapshot.certificate_not_after
            and curr_snapshot.certificate_not_after
            and prev_snapshot.certificate_not_after != curr_snapshot.certificate_not_after
        ):
            add(
                "tls_expiry_changed",
                "M8",
                prev_snapshot.certificate_not_after,
                curr_snapshot.certificate_not_after,
                "INFORMATIONAL",
            )
        added_sans = sorted(set(curr_snapshot.certificate_sans) - set(prev_snapshot.certificate_sans))
        if added_sans and curr_snapshot.certificate_sans:
            add(
                "tls_san_added",
                "M8",
                f"{len(prev_snapshot.certificate_sans)} SAN entries",
                f"+{len(added_sans)}: {', '.join(added_sans[:5])}",
                "MEDIUM",
            )

    # 2. M9 Discovery changes
    if "M9" in prev_subs and "M9" in curr_subs:
        old_subs = set(prev_snapshot.subdomains)
        new_subs = set(curr_snapshot.subdomains)
        added_subs = sorted(new_subs - old_subs)
        removed_subs = sorted(old_subs - new_subs)
        if added_subs:
            add("subdomain_added", "M9", f"{len(old_subs)} subdomains", f"+{len(added_subs)}: {', '.join(added_subs[:5])}", "MEDIUM")
        if removed_subs:
            add("subdomain_removed", "M9", f"{len(old_subs)} subdomains", f"-{len(removed_subs)}: {', '.join(removed_subs[:5])}", "LOW")

        old_urls = set(prev_snapshot.public_urls)
        new_urls = set(curr_snapshot.public_urls)
        added_urls = sorted(new_urls - old_urls)
        removed_urls = sorted(old_urls - new_urls)
        if added_urls:
            add("public_url_added", "M9", f"{len(old_urls)} URLs", f"+{len(added_urls)}: {', '.join(added_urls[:4])}", "LOW")
        if removed_urls:
            add("public_url_removed", "M9", f"{len(old_urls)} URLs", f"-{len(removed_urls)}: {', '.join(removed_urls[:4])}", "INFORMATIONAL")

        old_js = set(prev_snapshot.js_endpoints)
        new_js = set(curr_snapshot.js_endpoints)
        added_js = sorted(new_js - old_js)
        if added_js:
            add("js_endpoint_added", "M9", f"{len(old_js)} JS endpoints", f"+{len(added_js)}: {', '.join(added_js[:5])}", "MEDIUM")

    # 3. M10 / M12 Vulnerability changes
    vuln_prev_ok = ("M10" in prev_subs or "M12" in prev_subs)
    vuln_curr_ok = ("M10" in curr_subs or "M12" in curr_subs)
    if vuln_prev_ok and vuln_curr_ok:
        old_v = prev_snapshot.vulnerabilities
        new_v = curr_snapshot.vulnerabilities
        subs_tag = "M10" if "M10" in curr_subs else "M12"
        for cid in sorted(set(new_v) - set(old_v)):
            meta = new_v[cid]
            is_kev = bool(meta.get("kev_listed"))
            sev_raw = str(meta.get("cvss_severity") or "MEDIUM").upper()
            sev: AlertSeverity = (
                "CRITICAL"
                if (is_kev or sev_raw == "CRITICAL")
                else "HIGH"
                if sev_raw == "HIGH"
                else "MEDIUM"
            )
            add(
                "cve_added",
                subs_tag,
                "not previously matched",
                f"{cid} (CVSS={meta.get('cvss_score')}, KEV={is_kev}, conf={meta.get('confidence')})",
                sev,
            )
        for cid in sorted(set(old_v) - set(new_v)):
            add(
                "cve_removed",
                subs_tag,
                cid,
                f"{cid} no longer matched against current observation baseline",
                "INFORMATIONAL",
            )
        for cid in sorted(set(old_v) & set(new_v)):
            prev_m, curr_m = old_v[cid], new_v[cid]
            if not prev_m.get("kev_listed") and curr_m.get("kev_listed"):
                add("kev_added", subs_tag, f"{cid} KEV=false", f"{cid} newly listed in CISA KEV", "CRITICAL", "CONFIRMED")
            p_epss = prev_m.get("epss_score")
            c_epss = curr_m.get("epss_score")
            if isinstance(p_epss, (int, float)) and isinstance(c_epss, (int, float)) and (c_epss - p_epss) >= epss_spike_threshold:
                add("epss_spike", subs_tag, f"{cid} EPSS={p_epss:.3f}", f"{cid} EPSS rose to {c_epss:.3f}", "HIGH")
            if prev_m.get("confidence") != "confirmed_version_match" and curr_m.get("confidence") == "confirmed_version_match":
                add(
                    "vuln_confidence_upgraded",
                    subs_tag,
                    f"{cid}: {prev_m.get('confidence')}",
                    f"{cid}: upgraded to confirmed_version_match",
                    "HIGH",
                    "CONFIRMED",
                )

    # 4. M11 Repository changes
    if "M11" in prev_subs and "M11" in curr_subs:
        if prev_snapshot.repo_default_branch and curr_snapshot.repo_default_branch and prev_snapshot.repo_default_branch != curr_snapshot.repo_default_branch:
            add("repo_branch_changed", "M11", prev_snapshot.repo_default_branch, curr_snapshot.repo_default_branch, "MEDIUM")
        if prev_snapshot.repo_archived is not None and curr_snapshot.repo_archived is not None and prev_snapshot.repo_archived != curr_snapshot.repo_archived:
            add("repo_archive_status_changed", "M11", str(prev_snapshot.repo_archived), str(curr_snapshot.repo_archived), "LOW")
        if prev_snapshot.repo_visibility and curr_snapshot.repo_visibility and prev_snapshot.repo_visibility != curr_snapshot.repo_visibility:
            add("repo_visibility_changed", "M11", prev_snapshot.repo_visibility, curr_snapshot.repo_visibility, "HIGH")

        old_man = set(prev_snapshot.repo_manifests)
        new_man = set(curr_snapshot.repo_manifests)
        if new_man - old_man:
            add("repo_manifest_added", "M11", f"{len(old_man)} manifests", f"+{len(new_man - old_man)}: {', '.join(sorted(new_man - old_man)[:4])}", "LOW")
        if old_man - new_man:
            add("repo_manifest_removed", "M11", f"{len(old_man)} manifests", f"-{len(old_man - new_man)}: {', '.join(sorted(old_man - new_man)[:4])}", "LOW")

        added_f = sorted(set(curr_snapshot.repo_finding_ids) - set(prev_snapshot.repo_finding_ids))
        if added_f:
            add("repo_finding_added", "M11", f"{len(prev_snapshot.repo_finding_ids)} findings", f"+{len(added_f)}: {', '.join(added_f[:4])}", "HIGH")

        changed_hashes = [
            p for p in sorted(set(curr_snapshot.repo_file_hashes) & set(prev_snapshot.repo_file_hashes))
            if prev_snapshot.repo_file_hashes[p] != curr_snapshot.repo_file_hashes[p]
        ]
        if changed_hashes:
            add("repo_file_hash_changed", "M11", "previous file hashes", f"{len(changed_hashes)} modified files: {', '.join(changed_hashes[:4])}", "MEDIUM")

    # 5. M12 Dependency, Supply-Chain & Secret Fingerprint changes
    if "M12" in prev_subs and "M12" in curr_subs:
        old_deps = prev_snapshot.dependencies
        new_deps = curr_snapshot.dependencies
        added_deps = sorted(set(new_deps) - set(old_deps))
        removed_deps = sorted(set(old_deps) - set(new_deps))
        if added_deps:
            add("dependency_added", "M12", f"{len(old_deps)} dependencies", f"+{len(added_deps)}: {', '.join(added_deps[:4])}", "LOW")
        if removed_deps:
            add("dependency_removed", "M12", f"{len(old_deps)} dependencies", f"-{len(removed_deps)}: {', '.join(removed_deps[:4])}", "INFORMATIONAL")

        ver_changes = [
            f"{k} ({old_deps[k]} -> {new_deps[k]})"
            for k in sorted(set(old_deps) & set(new_deps))
            if old_deps[k] != new_deps[k]
        ]
        if ver_changes:
            add("dependency_version_changed", "M12", "prior dependency versions", f"{len(ver_changes)} updated: {', '.join(ver_changes[:4])}", "MEDIUM")

        new_dep_warns = sorted(set(curr_snapshot.deprecated_packages) - set(prev_snapshot.deprecated_packages))
        if new_dep_warns:
            add("package_deprecated", "M12", "none deprecated", f"Newly deprecated: {', '.join(new_dep_warns[:5])}", "MEDIUM")

        new_sc = sorted(set(curr_snapshot.supply_chain_finding_ids) - set(prev_snapshot.supply_chain_finding_ids))
        if new_sc:
            add("supply_chain_warning_added", "M12", f"{len(prev_snapshot.supply_chain_finding_ids)} warnings", f"+{len(new_sc)}: {', '.join(new_sc[:4])}", "HIGH")

        old_sec = prev_snapshot.secret_fingerprints
        new_sec = curr_snapshot.secret_fingerprints
        for fp in sorted(set(new_sec) - set(old_sec)):
            meta = new_sec[fp]
            conf = meta.get("confidence", "MEDIUM")
            add(
                "secret_fingerprint_added",
                "M12",
                "absent in prior baseline",
                f"New secret fingerprint {fp[:12]} ({meta.get('secret_type')} in {meta.get('file_path')}; raw secret never stored)",
                "CRITICAL" if conf == "HIGH" else "HIGH",
                "CONFIRMED" if conf == "HIGH" else "HIGH",
            )
        for fp in sorted(set(old_sec) - set(new_sec)):
            meta = old_sec[fp]
            add(
                "secret_fingerprint_disappeared",
                "M12",
                f"fingerprint {fp[:12]} observed ({meta.get('file_path')})",
                f"Fingerprint {fp[:12]} no longer present in latest snapshot (note: disappearance does not prove revocation)",
                "INFORMATIONAL",
                "MEDIUM",
            )
        for fp in sorted(set(old_sec) & set(new_sec)):
            if old_sec[fp].get("confidence") != new_sec[fp].get("confidence"):
                add(
                    "secret_confidence_changed",
                    "M12",
                    f"{fp[:12]} conf={old_sec[fp].get('confidence')}",
                    f"{fp[:12]} conf={new_sec[fp].get('confidence')}",
                    "MEDIUM",
                )

    return changes

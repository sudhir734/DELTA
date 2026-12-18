"""PostgreSQL v11 DDL schema matching SQLite schema version 11."""

SCHEMA_VERSION = 11

POSTGRES_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS delta_schema_version (
        version INTEGER PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS provider_cache (
                        provider_name TEXT NOT NULL,
                        target_type TEXT NOT NULL
                            CHECK (target_type IN ('url', 'domain', 'ip')),
                        normalized_target TEXT NOT NULL
                            CHECK (length(normalized_target) BETWEEN 1 AND 2048),
                        response_payload TEXT NOT NULL
                            CHECK ((response_payload)::jsonb IS NOT NULL),
                        cached_at TIMESTAMPTZ NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL,
                        PRIMARY KEY (provider_name, target_type, normalized_target)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scans (
                        id TEXT PRIMARY KEY NOT NULL,
                        telegram_user_id BIGINT
                            CHECK (telegram_user_id IS NULL OR telegram_user_id > 0),
                        api_identity TEXT
                            CHECK (
                                api_identity IS NULL OR
                                length(api_identity) BETWEEN 1 AND 128
                            ),
                        target TEXT NOT NULL CHECK (length(target) BETWEEN 1 AND 2048),
                        target_type TEXT NOT NULL
                            CHECK (target_type IN ('URL', 'DOMAIN', 'IP')),
                        risk_score BIGINT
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
                            CHECK ((provider_results)::jsonb IS NOT NULL),
                        scan_status TEXT NOT NULL
                            CHECK (scan_status IN ('completed', 'failed', 'partial')),
                        created_at TIMESTAMPTZ NOT NULL,
                        CHECK (
                            (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                            OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                        )
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS intel_cache (
                        provider_name TEXT NOT NULL,
                        target_type TEXT NOT NULL
                            CHECK (target_type IN ('url', 'domain', 'ip')),
                        normalized_target TEXT NOT NULL
                            CHECK (length(normalized_target) BETWEEN 1 AND 2048),
                        response_payload TEXT NOT NULL
                            CHECK ((response_payload)::jsonb IS NOT NULL),
                        cached_at TIMESTAMPTZ NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL,
                        PRIMARY KEY (provider_name, target_type, normalized_target)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS domain_intel_reports (
                        scan_id TEXT PRIMARY KEY NOT NULL
                            REFERENCES scans(id) ON DELETE CASCADE,
                        normalized_target TEXT NOT NULL
                            CHECK (length(normalized_target) BETWEEN 1 AND 2048),
                        intel_payload TEXT NOT NULL
                            CHECK ((intel_payload)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS discovery_scans (
                        id TEXT PRIMARY KEY NOT NULL,
                        telegram_user_id BIGINT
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
                        subdomain_count BIGINT NOT NULL CHECK (subdomain_count >= 0),
                        url_count BIGINT NOT NULL CHECK (url_count >= 0),
                        endpoint_count BIGINT NOT NULL CHECK (endpoint_count >= 0),
                        report_json TEXT NOT NULL
                            CHECK ((report_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        CHECK (
                            (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                            OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                        )
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS discovery_assets (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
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
                        http_status BIGINT,
                        evidence TEXT,
                        discovered_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (discovery_id, asset_type, value)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS discovery_cache (
                        provider_name TEXT NOT NULL,
                        root_domain TEXT NOT NULL
                            CHECK (length(root_domain) BETWEEN 1 AND 253),
                        cache_key TEXT NOT NULL
                            CHECK (length(cache_key) BETWEEN 1 AND 2048),
                        response_payload TEXT NOT NULL
                            CHECK ((response_payload)::jsonb IS NOT NULL),
                        cached_at TIMESTAMPTZ NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL,
                        PRIMARY KEY (provider_name, root_domain, cache_key)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cve_records (
                        cve_id TEXT PRIMARY KEY NOT NULL
                            CHECK (cve_id LIKE 'CVE-%'),
                        cvss_score DOUBLE PRECISION
                            CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)),
                        cvss_severity TEXT,
                        epss_score DOUBLE PRECISION
                            CHECK (epss_score IS NULL OR (epss_score >= 0 AND epss_score <= 1)),
                        kev_listed BIGINT NOT NULL CHECK (kev_listed IN (0, 1)),
                        record_json TEXT NOT NULL CHECK ((record_json)::jsonb IS NOT NULL),
                        updated_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vuln_provider_cache (
                        provider_name TEXT NOT NULL,
                        cache_key TEXT NOT NULL
                            CHECK (length(cache_key) BETWEEN 1 AND 2048),
                        response_payload TEXT NOT NULL
                            CHECK ((response_payload)::jsonb IS NOT NULL),
                        cached_at TIMESTAMPTZ NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL,
                        PRIMARY KEY (provider_name, cache_key)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vulnerability_assessments (
                        id TEXT PRIMARY KEY NOT NULL,
                        telegram_user_id BIGINT
                            CHECK (telegram_user_id IS NULL OR telegram_user_id > 0),
                        api_identity TEXT
                            CHECK (
                                api_identity IS NULL OR
                                length(api_identity) BETWEEN 1 AND 128
                            ),
                        target TEXT NOT NULL CHECK (length(target) BETWEEN 1 AND 2048),
                        assessment_status TEXT NOT NULL
                            CHECK (assessment_status IN ('completed', 'partial', 'failed')),
                        finding_count BIGINT NOT NULL CHECK (finding_count >= 0),
                        kev_count BIGINT NOT NULL CHECK (kev_count >= 0),
                        highest_priority BIGINT
                            CHECK (highest_priority IS NULL OR highest_priority BETWEEN 0 AND 100),
                        report_json TEXT NOT NULL CHECK ((report_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        CHECK (
                            (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                            OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                        )
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vulnerability_findings (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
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
                        cvss_score DOUBLE PRECISION,
                        cvss_severity TEXT,
                        epss_score DOUBLE PRECISION,
                        kev_listed BIGINT NOT NULL CHECK (kev_listed IN (0, 1)),
                        delta_priority_score BIGINT NOT NULL CHECK (delta_priority_score BETWEEN 0 AND 100),
                        delta_priority_level TEXT NOT NULL,
                        finding_json TEXT NOT NULL CHECK ((finding_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (assessment_id, cve_id, asset_identifier)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_scans (
                        id TEXT PRIMARY KEY NOT NULL,
                        telegram_user_id BIGINT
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
                        risk_score BIGINT
                            CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
                        risk_category TEXT NOT NULL
                            CHECK (risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                        confidence TEXT NOT NULL
                            CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
                        finding_count BIGINT NOT NULL CHECK (finding_count >= 0),
                        secret_count BIGINT NOT NULL CHECK (secret_count >= 0),
                        dependency_count BIGINT NOT NULL CHECK (dependency_count >= 0),
                        files_analyzed BIGINT NOT NULL CHECK (files_analyzed >= 0),
                        report_json TEXT NOT NULL CHECK ((report_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        CHECK (
                            (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                            OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                        )
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_metadata (
                        scan_id TEXT PRIMARY KEY NOT NULL
                            REFERENCES repo_scans(id) ON DELETE CASCADE,
                        default_branch TEXT,
                        visibility TEXT,
                        primary_language TEXT,
                        stars_count BIGINT CHECK (stars_count IS NULL OR stars_count >= 0),
                        forks_count BIGINT CHECK (forks_count IS NULL OR forks_count >= 0),
                        size_kb BIGINT CHECK (size_kb IS NULL OR size_kb >= 0),
                        file_count BIGINT NOT NULL CHECK (file_count >= 0),
                        license_name TEXT,
                        source TEXT NOT NULL,
                        retrieved_at TIMESTAMPTZ NOT NULL,
                        metadata_json TEXT NOT NULL CHECK ((metadata_json)::jsonb IS NOT NULL)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_file_analyses (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        scan_id TEXT NOT NULL
                            REFERENCES repo_scans(id) ON DELETE CASCADE,
                        file_path TEXT NOT NULL CHECK (length(file_path) BETWEEN 1 AND 1024),
                        language TEXT,
                        file_size BIGINT CHECK (file_size IS NULL OR file_size >= 0),
                        sha256 TEXT,
                        analyzed BIGINT NOT NULL CHECK (analyzed IN (0, 1)),
                        skip_reason TEXT,
                        reputation_status TEXT,
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (scan_id, file_path)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_hash_cache (
                        provider_name TEXT NOT NULL,
                        sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
                        response_payload TEXT NOT NULL CHECK ((response_payload)::jsonb IS NOT NULL),
                        cached_at TIMESTAMPTZ NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL,
                        PRIMARY KEY (provider_name, sha256)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_dependencies (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        scan_id TEXT NOT NULL
                            REFERENCES repo_scans(id) ON DELETE CASCADE,
                        manifest_path TEXT NOT NULL CHECK (length(manifest_path) BETWEEN 1 AND 1024),
                        ecosystem TEXT NOT NULL,
                        package_name TEXT NOT NULL CHECK (length(package_name) BETWEEN 1 AND 256),
                        declared_version TEXT NOT NULL DEFAULT '',
                        normalized_version TEXT,
                        dep_json TEXT NOT NULL CHECK ((dep_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (scan_id, manifest_path, package_name, declared_version)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_findings (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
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
                        line_number BIGINT CHECK (line_number IS NULL OR line_number >= 1),
                        masked_evidence TEXT NOT NULL,
                        finding_json TEXT NOT NULL CHECK ((finding_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (scan_id, rule_id, file_path, line_number, masked_evidence)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dependency_scans (
                        id TEXT PRIMARY KEY NOT NULL,
                        telegram_user_id BIGINT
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
                        overall_risk_score BIGINT
                            CHECK (overall_risk_score IS NULL OR overall_risk_score BETWEEN 0 AND 100),
                        overall_risk_category TEXT NOT NULL
                            CHECK (overall_risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                        dependency_risk_score BIGINT
                            CHECK (dependency_risk_score IS NULL OR dependency_risk_score BETWEEN 0 AND 100),
                        secret_exposure_score BIGINT
                            CHECK (secret_exposure_score IS NULL OR secret_exposure_score BETWEEN 0 AND 100),
                        supply_chain_score BIGINT
                            CHECK (supply_chain_score IS NULL OR supply_chain_score BETWEEN 0 AND 100),
                        direct_count BIGINT NOT NULL CHECK (direct_count >= 0),
                        transitive_count BIGINT NOT NULL CHECK (transitive_count >= 0),
                        vulnerable_count BIGINT NOT NULL CHECK (vulnerable_count >= 0),
                        secret_count BIGINT NOT NULL CHECK (secret_count >= 0),
                        supply_chain_count BIGINT NOT NULL CHECK (supply_chain_count >= 0),
                        report_json TEXT NOT NULL CHECK ((report_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        CHECK (
                            (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                            OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                        )
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dependency_nodes (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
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
                        node_json TEXT NOT NULL CHECK ((node_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (scan_id, node_id)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dependency_edges (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        scan_id TEXT NOT NULL
                            REFERENCES dependency_scans(id) ON DELETE CASCADE,
                        parent_node_id TEXT NOT NULL,
                        child_node_id TEXT NOT NULL,
                        depth BIGINT NOT NULL CHECK (depth >= 0),
                        source_manifest TEXT NOT NULL,
                        edge_json TEXT NOT NULL CHECK ((edge_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (scan_id, parent_node_id, child_node_id, source_manifest)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dependency_vulnerabilities (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        scan_id TEXT NOT NULL
                            REFERENCES dependency_scans(id) ON DELETE CASCADE,
                        node_id TEXT NOT NULL,
                        cve_id TEXT NOT NULL,
                        ecosystem TEXT NOT NULL,
                        package_name TEXT NOT NULL,
                        resolved_version TEXT NOT NULL DEFAULT '',
                        match_confidence TEXT NOT NULL,
                        kev_listed BIGINT NOT NULL CHECK (kev_listed IN (0, 1)),
                        delta_priority_score BIGINT NOT NULL CHECK (delta_priority_score BETWEEN 0 AND 100),
                        vuln_json TEXT NOT NULL CHECK ((vuln_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (scan_id, node_id, cve_id)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS package_metadata (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        scan_id TEXT NOT NULL
                            REFERENCES dependency_scans(id) ON DELETE CASCADE,
                        ecosystem TEXT NOT NULL,
                        normalized_name TEXT NOT NULL,
                        latest_version TEXT,
                        deprecated BIGINT NOT NULL CHECK (deprecated IN (0, 1)),
                        source_registry TEXT NOT NULL,
                        metadata_json TEXT NOT NULL CHECK ((metadata_json)::jsonb IS NOT NULL),
                        retrieved_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (scan_id, ecosystem, normalized_name)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS package_registry_cache (
                        ecosystem TEXT NOT NULL,
                        normalized_name TEXT NOT NULL,
                        payload_json TEXT NOT NULL CHECK ((payload_json)::jsonb IS NOT NULL),
                        cached_at TIMESTAMPTZ NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL,
                        PRIMARY KEY (ecosystem, normalized_name)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS secret_intelligence (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        scan_id TEXT NOT NULL
                            REFERENCES dependency_scans(id) ON DELETE CASCADE,
                        secret_type TEXT NOT NULL,
                        provider TEXT NOT NULL,
                        rule_id TEXT NOT NULL,
                        file_path TEXT NOT NULL CHECK (length(file_path) BETWEEN 1 AND 1024),
                        line_number BIGINT CHECK (line_number IS NULL OR line_number >= 1),
                        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
                        hmac_fingerprint TEXT NOT NULL CHECK (length(hmac_fingerprint) BETWEEN 8 AND 128),
                        masked_evidence TEXT NOT NULL,
                        duplicate_status TEXT NOT NULL CHECK (duplicate_status IN ('unique', 'duplicate_in_scan', 'duplicate_across_scans')),
                        secret_json TEXT NOT NULL CHECK ((secret_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (scan_id, rule_id, file_path, line_number, hmac_fingerprint)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS secret_fingerprints (
                        tenant_scope TEXT NOT NULL,
                        hmac_fingerprint TEXT NOT NULL CHECK (length(hmac_fingerprint) BETWEEN 8 AND 128),
                        secret_type TEXT NOT NULL,
                        first_seen_at TIMESTAMPTZ NOT NULL,
                        last_seen_at TIMESTAMPTZ NOT NULL,
                        occurrence_count BIGINT NOT NULL CHECK (occurrence_count >= 1),
                        last_scan_id TEXT NOT NULL,
                        PRIMARY KEY (tenant_scope, hmac_fingerprint)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS supply_chain_findings (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        scan_id TEXT NOT NULL
                            REFERENCES dependency_scans(id) ON DELETE CASCADE,
                        finding_id TEXT NOT NULL,
                        indicator_type TEXT NOT NULL,
                        package_name TEXT NOT NULL DEFAULT '',
                        ecosystem TEXT NOT NULL DEFAULT '',
                        severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
                        confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
                        finding_json TEXT NOT NULL CHECK ((finding_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (scan_id, finding_id)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dependency_risk_assessments (
                        scan_id TEXT PRIMARY KEY NOT NULL
                            REFERENCES dependency_scans(id) ON DELETE CASCADE,
                        overall_risk_score BIGINT
                            CHECK (overall_risk_score IS NULL OR overall_risk_score BETWEEN 0 AND 100),
                        overall_risk_category TEXT NOT NULL
                            CHECK (overall_risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                        dependency_risk_score BIGINT NOT NULL CHECK (dependency_risk_score BETWEEN 0 AND 100),
                        secret_exposure_score BIGINT NOT NULL CHECK (secret_exposure_score BETWEEN 0 AND 100),
                        supply_chain_score BIGINT NOT NULL CHECK (supply_chain_score BETWEEN 0 AND 100),
                        breakdown_json TEXT NOT NULL CHECK ((breakdown_json)::jsonb IS NOT NULL),
                        created_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS intelligence_entities (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                        entity_id TEXT NOT NULL CHECK (length(entity_id) BETWEEN 3 AND 512),
                        entity_type TEXT NOT NULL,
                        display_value TEXT NOT NULL CHECK (length(display_value) BETWEEN 1 AND 512),
                        normalized_value TEXT NOT NULL CHECK (length(normalized_value) BETWEEN 1 AND 512),
                        first_seen_at TIMESTAMPTZ NOT NULL,
                        last_seen_at TIMESTAMPTZ NOT NULL,
                        confidence TEXT NOT NULL
                            CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                        sources_json TEXT NOT NULL CHECK ((sources_json)::jsonb IS NOT NULL),
                        metadata_json TEXT NOT NULL CHECK ((metadata_json)::jsonb IS NOT NULL),
                        UNIQUE (tenant_scope, entity_id)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS intelligence_entity_aliases (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        tenant_scope TEXT NOT NULL,
                        entity_id TEXT NOT NULL,
                        alias_value TEXT NOT NULL CHECK (length(alias_value) BETWEEN 1 AND 512),
                        source_subsystem TEXT NOT NULL,
                        evidence_ref TEXT NOT NULL,
                        confidence TEXT NOT NULL
                            CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                        created_at TIMESTAMPTZ NOT NULL,
                        FOREIGN KEY (tenant_scope, entity_id)
                            REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                        UNIQUE (tenant_scope, entity_id, alias_value)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS entity_observations (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        tenant_scope TEXT NOT NULL,
                        entity_id TEXT NOT NULL,
                        source_subsystem TEXT NOT NULL,
                        source_record_id TEXT NOT NULL,
                        observed_at TIMESTAMPTZ NOT NULL,
                        ingested_at TIMESTAMPTZ NOT NULL,
                        confidence TEXT NOT NULL
                            CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                        payload_json TEXT NOT NULL CHECK ((payload_json)::jsonb IS NOT NULL),
                        FOREIGN KEY (tenant_scope, entity_id)
                            REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                        UNIQUE (tenant_scope, entity_id, source_subsystem, source_record_id)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS entity_relationships (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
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
                        first_observed_at TIMESTAMPTZ NOT NULL,
                        last_observed_at TIMESTAMPTZ NOT NULL,
                        validity_status TEXT NOT NULL
                            CHECK (validity_status IN ('active', 'stale', 'disputed', 'retracted')),
                        explanation TEXT NOT NULL,
                        FOREIGN KEY (tenant_scope, source_entity_id)
                            REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                        FOREIGN KEY (tenant_scope, target_entity_id)
                            REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                        UNIQUE (tenant_scope, source_entity_id, target_entity_id, relationship_type, source_subsystem)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS investigations (
                        id TEXT PRIMARY KEY NOT NULL,
                        tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                        telegram_user_id BIGINT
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
                        overall_risk_score BIGINT
                            CHECK (overall_risk_score IS NULL OR overall_risk_score BETWEEN 0 AND 100),
                        overall_risk_category TEXT NOT NULL DEFAULT 'UNKNOWN'
                            CHECK (overall_risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                        entity_count BIGINT NOT NULL DEFAULT 0 CHECK (entity_count >= 0),
                        evidence_count BIGINT NOT NULL DEFAULT 0 CHECK (evidence_count >= 0),
                        created_at TIMESTAMPTZ NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL,
                        CHECK (
                            (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                            OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                        )
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS investigation_entities (
                        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                        investigation_id TEXT NOT NULL
                            REFERENCES investigations(id) ON DELETE CASCADE,
                        tenant_scope TEXT NOT NULL,
                        entity_id TEXT NOT NULL,
                        added_at TIMESTAMPTZ NOT NULL,
                        role TEXT NOT NULL DEFAULT 'subject',
                        FOREIGN KEY (tenant_scope, entity_id)
                            REFERENCES intelligence_entities(tenant_scope, entity_id) ON DELETE CASCADE,
                        UNIQUE (investigation_id, entity_id)
                    )
    """,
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
                        observed_at TIMESTAMPTZ NOT NULL,
                        collected_at TIMESTAMPTZ NOT NULL,
                        confidence TEXT NOT NULL
                            CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                        integrity_hash TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        payload_json TEXT NOT NULL CHECK ((payload_json)::jsonb IS NOT NULL),
                        UNIQUE (investigation_id, source_subsystem, source_record_ref, evidence_type, summary)
                    )
    """,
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
                        event_time TIMESTAMPTZ NOT NULL,
                        ingested_at TIMESTAMPTZ NOT NULL,
                        summary TEXT NOT NULL,
                        details_json TEXT NOT NULL CHECK ((details_json)::jsonb IS NOT NULL),
                        UNIQUE (investigation_id, event_type, source_subsystem, entity_id, event_time, summary)
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS investigation_notes (
                        note_id TEXT PRIMARY KEY NOT NULL,
                        investigation_id TEXT NOT NULL
                            REFERENCES investigations(id) ON DELETE CASCADE,
                        tenant_scope TEXT NOT NULL,
                        author_label TEXT NOT NULL,
                        content TEXT NOT NULL CHECK (length(content) BETWEEN 1 AND 4000),
                        entity_id TEXT,
                        created_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS correlation_results (
                        correlation_id TEXT PRIMARY KEY NOT NULL,
                        investigation_id TEXT REFERENCES investigations(id) ON DELETE CASCADE,
                        tenant_scope TEXT NOT NULL,
                        rule_id TEXT NOT NULL,
                        source_entity_ids_json TEXT NOT NULL CHECK ((source_entity_ids_json)::jsonb IS NOT NULL),
                        target_entity_ids_json TEXT NOT NULL CHECK ((target_entity_ids_json)::jsonb IS NOT NULL),
                        evidence_summary TEXT NOT NULL,
                        confidence TEXT NOT NULL
                            CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                        explanation TEXT NOT NULL,
                        source_timestamps_json TEXT NOT NULL CHECK ((source_timestamps_json)::jsonb IS NOT NULL),
                        correlated_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS unified_risk_assessments (
                        assessment_id TEXT PRIMARY KEY NOT NULL,
                        investigation_id TEXT NOT NULL
                            REFERENCES investigations(id) ON DELETE CASCADE,
                        tenant_scope TEXT NOT NULL,
                        overall_risk_score BIGINT
                            CHECK (overall_risk_score IS NULL OR overall_risk_score BETWEEN 0 AND 100),
                        overall_risk_category TEXT NOT NULL
                            CHECK (overall_risk_category IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
                        confidence TEXT NOT NULL
                            CHECK (confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                        assessment_json TEXT NOT NULL CHECK ((assessment_json)::jsonb IS NOT NULL),
                        assessed_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS investigation_reports (
                        report_id TEXT PRIMARY KEY NOT NULL,
                        investigation_id TEXT NOT NULL
                            REFERENCES investigations(id) ON DELETE CASCADE,
                        tenant_scope TEXT NOT NULL,
                        report_json TEXT NOT NULL CHECK ((report_json)::jsonb IS NOT NULL),
                        generated_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS monitored_assets (
                        id TEXT PRIMARY KEY NOT NULL,
                        tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                        telegram_user_id BIGINT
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
                        interval_hours BIGINT NOT NULL DEFAULT 24 CHECK (interval_hours BETWEEN 1 AND 720),
                        next_run_at TIMESTAMPTZ,
                        last_attempted_at TIMESTAMPTZ,
                        last_succeeded_at TIMESTAMPTZ,
                        last_status TEXT NOT NULL DEFAULT 'never_run'
                            CHECK (last_status IN ('never_run', 'completed', 'partial', 'failed', 'running')),
                        last_risk_category TEXT NOT NULL DEFAULT 'UNKNOWN',
                        created_at TIMESTAMPTZ NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (tenant_scope, asset_type, normalized_identifier),
                        CHECK (
                            (telegram_user_id IS NOT NULL AND api_identity IS NULL)
                            OR (telegram_user_id IS NULL AND api_identity IS NOT NULL)
                        )
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS monitoring_profiles (
                        profile_id TEXT PRIMARY KEY NOT NULL,
                        tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                        name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
                        tier TEXT NOT NULL CHECK (tier IN ('BASIC', 'STANDARD', 'ADVANCED', 'CUSTOM')),
                        modules_json TEXT NOT NULL CHECK ((modules_json)::jsonb IS NOT NULL),
                        interval_hours BIGINT NOT NULL CHECK (interval_hours BETWEEN 1 AND 720),
                        max_duration_seconds BIGINT NOT NULL CHECK (max_duration_seconds BETWEEN 10 AND 3600),
                        max_provider_requests BIGINT NOT NULL CHECK (max_provider_requests BETWEEN 1 AND 200),
                        sensitivity TEXT NOT NULL CHECK (sensitivity IN ('low', 'medium', 'high')),
                        alert_threshold TEXT NOT NULL
                            CHECK (alert_threshold IN ('INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                        max_retries BIGINT NOT NULL CHECK (max_retries BETWEEN 0 AND 10),
                        is_builtin BIGINT NOT NULL DEFAULT 0 CHECK (is_builtin IN (0, 1)),
                        created_at TIMESTAMPTZ NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL
                    )
    """,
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
                        lease_expires_at TIMESTAMPTZ,
                        attempt_count BIGINT NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
                        max_retries BIGINT NOT NULL DEFAULT 3 CHECK (max_retries BETWEEN 0 AND 10),
                        scheduled_for TEXT NOT NULL,
                        started_at TIMESTAMPTZ,
                        completed_at TIMESTAMPTZ,
                        error_message TEXT,
                        created_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS monitoring_executions (
                        execution_id TEXT PRIMARY KEY NOT NULL,
                        job_id TEXT NOT NULL
                            REFERENCES monitoring_jobs(job_id) ON DELETE CASCADE,
                        tenant_scope TEXT NOT NULL,
                        asset_id TEXT NOT NULL
                            REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        status TEXT NOT NULL CHECK (status IN ('COMPLETED', 'PARTIAL', 'FAILED', 'CANCELLED')),
                        duration_ms BIGINT NOT NULL CHECK (duration_ms >= 0),
                        provider_requests_used BIGINT NOT NULL DEFAULT 0 CHECK (provider_requests_used >= 0),
                        changes_detected BIGINT NOT NULL DEFAULT 0 CHECK (changes_detected >= 0),
                        detections_triggered BIGINT NOT NULL DEFAULT 0 CHECK (detections_triggered >= 0),
                        alerts_created BIGINT NOT NULL DEFAULT 0 CHECK (alerts_created >= 0),
                        provider_statuses_json TEXT NOT NULL CHECK ((provider_statuses_json)::jsonb IS NOT NULL),
                        errors_json TEXT NOT NULL CHECK ((errors_json)::jsonb IS NOT NULL),
                        started_at TIMESTAMPTZ NOT NULL,
                        completed_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS monitoring_baselines (
                        baseline_id TEXT PRIMARY KEY NOT NULL,
                        tenant_scope TEXT NOT NULL,
                        asset_id TEXT NOT NULL
                            REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        version BIGINT NOT NULL CHECK (version >= 1),
                        snapshot_hash TEXT NOT NULL,
                        snapshot_json TEXT NOT NULL CHECK ((snapshot_json)::jsonb IS NOT NULL),
                        source_refs_json TEXT NOT NULL CHECK ((source_refs_json)::jsonb IS NOT NULL),
                        is_current BIGINT NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
                        created_at TIMESTAMPTZ NOT NULL,
                        UNIQUE (asset_id, version)
                    )
    """,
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
                        payload_json TEXT NOT NULL CHECK ((payload_json)::jsonb IS NOT NULL),
                        observed_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS asset_changes (
                        change_id TEXT PRIMARY KEY NOT NULL,
                        tenant_scope TEXT NOT NULL,
                        asset_id TEXT NOT NULL
                            REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        execution_id TEXT
                            REFERENCES monitoring_executions(execution_id) ON DELETE SET NULL,
                        baseline_from_version BIGINT,
                        baseline_to_version BIGINT,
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
                        first_observed_at TIMESTAMPTZ NOT NULL,
                        detected_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS threat_hunting_rules (
                        rule_id TEXT PRIMARY KEY NOT NULL,
                        tenant_scope TEXT NOT NULL CHECK (length(tenant_scope) BETWEEN 3 AND 140),
                        name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
                        description TEXT NOT NULL,
                        category TEXT NOT NULL,
                        severity TEXT NOT NULL
                            CHECK (severity IN ('INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                        enabled BIGINT NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
                        rule_version BIGINT NOT NULL DEFAULT 1 CHECK (rule_version >= 1),
                        min_confidence TEXT NOT NULL
                            CHECK (min_confidence IN ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT')),
                        conditions_json TEXT NOT NULL CHECK ((conditions_json)::jsonb IS NOT NULL),
                        data_sources_json TEXT NOT NULL CHECK ((data_sources_json)::jsonb IS NOT NULL),
                        recommended_action TEXT NOT NULL,
                        is_builtin BIGINT NOT NULL DEFAULT 0 CHECK (is_builtin IN (0, 1)),
                        created_at TIMESTAMPTZ NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL
                    )
    """,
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
                        evidence_json TEXT NOT NULL CHECK ((evidence_json)::jsonb IS NOT NULL),
                        recommended_action TEXT NOT NULL,
                        dedup_key TEXT NOT NULL,
                        detected_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS monitoring_alerts (
                        alert_id TEXT PRIMARY KEY NOT NULL,
                        tenant_scope TEXT NOT NULL,
                        asset_id TEXT REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        detection_id TEXT REFERENCES threat_detections(detection_id) ON DELETE SET NULL,
                        dedup_key TEXT NOT NULL,
                        severity TEXT NOT NULL
                            CHECK (severity IN ('INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                        priority_score BIGINT NOT NULL CHECK (priority_score BETWEEN 0 AND 100),
                        status TEXT NOT NULL
                            CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'SUPPRESSED', 'ESCALATED')),
                        title TEXT NOT NULL,
                        description TEXT NOT NULL,
                        evidence_refs_json TEXT NOT NULL CHECK ((evidence_refs_json)::jsonb IS NOT NULL),
                        recommended_action TEXT NOT NULL,
                        occurrence_count BIGINT NOT NULL DEFAULT 1 CHECK (occurrence_count >= 1),
                        cooldown_until TEXT,
                        delivery_status TEXT NOT NULL DEFAULT 'pending'
                            CHECK (delivery_status IN ('pending', 'delivered', 'suppressed', 'failed')),
                        investigation_id TEXT,
                        acknowledged_by TEXT,
                        acknowledged_at TIMESTAMPTZ,
                        resolved_at TIMESTAMPTZ,
                        created_at TIMESTAMPTZ NOT NULL,
                        updated_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS alert_delivery_history (
                        delivery_id TEXT PRIMARY KEY NOT NULL,
                        alert_id TEXT NOT NULL
                            REFERENCES monitoring_alerts(alert_id) ON DELETE CASCADE,
                        tenant_scope TEXT NOT NULL,
                        channel TEXT NOT NULL CHECK (channel IN ('telegram', 'n8n', 'api', 'internal')),
                        status TEXT NOT NULL CHECK (status IN ('delivered', 'suppressed', 'failed')),
                        detail TEXT NOT NULL DEFAULT '',
                        delivered_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE TABLE IF NOT EXISTS monitoring_state (
                        state_key TEXT PRIMARY KEY NOT NULL,
                        tenant_scope TEXT NOT NULL,
                        state_json TEXT NOT NULL CHECK ((state_json)::jsonb IS NOT NULL),
                        updated_at TIMESTAMPTZ NOT NULL
                    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_provider_cache_expires
                    ON provider_cache (expires_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_scans_user_created
                    ON scans (telegram_user_id, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_scans_api_identity_created
                    ON scans (api_identity, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_scans_created
                    ON scans (created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_scans_target ON scans (target)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_intel_cache_expires
                    ON intel_cache (expires_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_domain_intel_target
                    ON domain_intel_reports (normalized_target, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_discovery_scans_user_created
                    ON discovery_scans (telegram_user_id, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_discovery_scans_api_created
                    ON discovery_scans (api_identity, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_discovery_scans_domain
                    ON discovery_scans (root_domain, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_discovery_assets_scan_type
                    ON discovery_assets (discovery_id, asset_type)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_discovery_cache_expires
                    ON discovery_cache (expires_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cve_records_kev_score
                    ON cve_records (kev_listed DESC, cvss_score DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_vuln_cache_expires
                    ON vuln_provider_cache (expires_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_vuln_assess_user_created
                    ON vulnerability_assessments (telegram_user_id, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_vuln_assess_api_created
                    ON vulnerability_assessments (api_identity, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_vuln_assess_target
                    ON vulnerability_assessments (target, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_vuln_findings_priority
                    ON vulnerability_findings (assessment_id, delta_priority_score DESC, kev_listed DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_vuln_findings_cve
                    ON vulnerability_findings (cve_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_repo_scans_user_created
                    ON repo_scans (telegram_user_id, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_repo_scans_api_created
                    ON repo_scans (api_identity, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_repo_scans_fullname
                    ON repo_scans (full_name, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_repo_files_scan
                    ON repo_file_analyses (scan_id, analyzed)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_repo_hash_cache_expires
                    ON repo_hash_cache (expires_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_repo_deps_scan
                    ON repo_dependencies (scan_id, ecosystem)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_repo_findings_scan_sev
                    ON repo_findings (scan_id, severity, finding_category)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_dep_scans_user_created
                    ON dependency_scans (telegram_user_id, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_dep_scans_api_created
                    ON dependency_scans (api_identity, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_dep_scans_fullname
                    ON dependency_scans (full_name, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_dep_nodes_scan_pkg
                    ON dependency_nodes (scan_id, ecosystem, normalized_name)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_dep_edges_scan
                    ON dependency_edges (scan_id, depth)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_dep_vulns_scan_score
                    ON dependency_vulnerabilities (scan_id, kev_listed DESC, delta_priority_score DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_pkg_reg_cache_expires
                    ON package_registry_cache (expires_at)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_secret_intel_scan
                    ON secret_intelligence (scan_id, provider, confidence)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_supply_chain_scan_sev
                    ON supply_chain_findings (scan_id, severity)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_intel_entities_type
                    ON intelligence_entities (tenant_scope, entity_type, normalized_value)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_entity_rels_src
                    ON entity_relationships (tenant_scope, source_entity_id, relationship_type)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_entity_rels_tgt
                    ON entity_relationships (tenant_scope, target_entity_id, relationship_type)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_investigations_tenant_updated
                    ON investigations (tenant_scope, updated_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_inv_evidence_inv
                    ON investigation_evidence (investigation_id, collected_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_inv_timeline_chrono
                    ON investigation_timeline (investigation_id, event_time DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_corr_results_inv
                    ON correlation_results (investigation_id, correlated_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_unified_risk_inv
                    ON unified_risk_assessments (investigation_id, assessed_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_monitored_assets_tenant_due
                    ON monitored_assets (tenant_scope, monitoring_status, next_run_at)
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_mon_jobs_active_unique
                    ON monitoring_jobs (asset_id, profile_id)
                    WHERE status IN ('PENDING', 'RUNNING')
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_mon_jobs_tenant_created
                    ON monitoring_jobs (tenant_scope, status, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_mon_exec_asset
                    ON monitoring_executions (tenant_scope, asset_id, completed_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_mon_baselines_asset
                    ON monitoring_baselines (tenant_scope, asset_id, version DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_asset_obs_asset
                    ON asset_observations (tenant_scope, asset_id, observed_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_asset_changes_asset
                    ON asset_changes (tenant_scope, asset_id, detected_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_threat_detections_tenant
                    ON threat_detections (tenant_scope, detected_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_mon_alerts_tenant
                    ON monitoring_alerts (tenant_scope, status, created_at DESC)
    """,
)

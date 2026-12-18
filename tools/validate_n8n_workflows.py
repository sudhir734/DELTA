"""Automated static & contract validator for DELTA n8n workflow JSON files."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import tempfile
from collections import Counter
from typing import Any

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

_N8N_KNOWN_NODES_PATH = pathlib.Path(
    r"C:\Users\gunna\AppData\Roaming\npm\node_modules\n8n\node_modules\n8n-nodes-base\dist\known\nodes.json"
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("telegram_bot_token", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("virustotal_hex_key", re.compile(r"(?i)x-apikey[\"']?\s*[:=]\s*[\"'][0-9a-f]{64}[\"']")),
)

_UNSAFE_CODE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("child_process", re.compile(r"child_process|require\s*\(")),
    ("dynamic_eval", re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")),
)

_CANONICAL_API_PATH_RE = re.compile(
    r"(['\"])(/(?:health|status|scan|history|dashboard|reports|intel|discovery|vulnerabilities|repos|dependencies|investigations|intelligence|monitoring)[A-Za-z0-9_/?=&{}\.-]*)\1"
)


def _load_n8n_catalogue() -> tuple[set[str] | None, str | None]:
    if not _N8N_KNOWN_NODES_PATH.exists():
        return None, None
    try:
        data = json.loads(_N8N_KNOWN_NODES_PATH.read_text(encoding="utf-8"))
        pkg_path = _N8N_KNOWN_NODES_PATH.parents[2] / "package.json"
        ver = None
        if pkg_path.exists():
            ver = json.loads(pkg_path.read_text(encoding="utf-8")).get("version")
        return {f"n8n-nodes-base.{k}" for k in data}, ver
    except Exception:  # noqa: BLE001
        return None, None


def _load_backend_openapi_paths() -> list[tuple[str, set[str]]]:
    from backend.app import create_app
    from bot.config import Settings

    with tempfile.TemporaryDirectory() as td:
        s = Settings(
            telegram_bot_token=None,
            max_requests_per_minute=5,
            virustotal_api_key=None,
            virustotal_timeout_seconds=10.0,
            database_path=pathlib.Path(td) / "openapi_val.sqlite3",
            n8n_webhook_url=None,
            n8n_webhook_secret=None,
            delta_api_keys=("validator-dummy",),
        )
        app = create_app(s)
        try:
            spec = app.openapi()
            out: list[tuple[str, set[str]]] = []
            for path, ops in spec.get("paths", {}).items():
                out.append((path, {m.upper() for m in ops}))
            return out
        finally:
            app.state.runtime.database.close()


def _match_openapi_route(
    candidate_path: str,
    method: str,
    routes: list[tuple[str, set[str]]],
) -> bool:
    clean = candidate_path.split("?", 1)[0].rstrip("/") or "/"
    # Replace dynamic trailing placeholder markers like /reports/ or /investigations/
    segs = [s for s in clean.split("/") if s]
    for route_tmpl, methods in routes:
        if method.upper() not in methods:
            continue
        r_segs = [s for s in route_tmpl.split("/") if s]
        # Exact path or prefix with path params (when URL uses JS concatenation ending in '/' + expr)
        if (
            candidate_path.split("?", 1)[0].endswith("/")
            and len(r_segs) >= len(segs)
            and r_segs[: len(segs)] == segs
        ):
            return True
        if len(r_segs) != len(segs):
            continue
        if all(rs.startswith("{") or rs == cs for rs, cs in zip(r_segs, segs, strict=True)):
            return True
    return False


def validate_all_workflows(n8n_root: pathlib.Path | None = None) -> dict[str, Any]:
    root = n8n_root or (PROJECT_ROOT / "n8n")
    docs_root = PROJECT_ROOT / "docs"
    all_doc_text = "\n".join(
        p.read_text(encoding="utf-8", errors="ignore")
        for p in docs_root.glob("*.md")
    ) if docs_root.exists() else ""

    catalogue, n8n_version = _load_n8n_catalogue()
    openapi_routes = _load_backend_openapi_paths()

    files = sorted(root.rglob("*.json"))
    known_wf_ids: set[str] = set()
    parsed_workflows: list[tuple[pathlib.Path, dict[str, Any], str]] = []

    confirmed_errors: list[dict[str, str]] = []
    security_warnings: list[dict[str, str]] = []
    version_warnings: list[dict[str, str]] = []
    info_findings: list[dict[str, str]] = []

    if catalogue is None:
        version_warnings.append(
            {
                "file": "*",
                "code": "INCOMPLETE_CATALOGUE",
                "message": "Installed n8n node catalogue not found; node type verification marked incomplete.",
            }
        )

    for wf_path in files:
        rel = wf_path.relative_to(PROJECT_ROOT).as_posix()
        try:
            raw = wf_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            confirmed_errors.append(
                {"file": rel, "code": "INVALID_JSON", "message": f"Invalid JSON ({type(exc).__name__}): {exc}"}
            )
            continue

        if not isinstance(data, dict):
            confirmed_errors.append({"file": rel, "code": "INVALID_ROOT", "message": "Root must be a JSON object."})
            continue
        parsed_workflows.append((wf_path, data, raw))
        for k in ("name", "nodes", "connections"):
            if k not in data:
                confirmed_errors.append({"file": rel, "code": "MISSING_FIELD", "message": f"Missing top-level field '{k}'."})
        if data.get("versionId"):
            known_wf_ids.add(str(data["versionId"]))
        if data.get("id"):
            known_wf_ids.add(str(data["id"]))

    wf_names = Counter(d.get("name", "") for _, d, _ in parsed_workflows)
    wf_vids = Counter(d.get("versionId", "") for _, d, _ in parsed_workflows if d.get("versionId"))
    webhook_paths_seen: dict[str, list[str]] = {}
    workflow_results: list[dict[str, Any]] = []

    for wf_path, data, raw in parsed_workflows:
        rel = wf_path.relative_to(PROJECT_ROOT).as_posix()
        wf_name = str(data.get("name", ""))
        nodes: list[dict[str, Any]] = data.get("nodes", []) if isinstance(data.get("nodes"), list) else []
        connections: dict[str, Any] = data.get("connections", {}) if isinstance(data.get("connections"), dict) else {}

        if wf_names[wf_name] > 1:
            confirmed_errors.append({"file": rel, "code": "DUPLICATE_WORKFLOW_NAME", "message": f"Duplicate name '{wf_name}'."})
        vid = data.get("versionId")
        if vid and wf_vids[vid] > 1:
            confirmed_errors.append({"file": rel, "code": "DUPLICATE_WORKFLOW_ID", "message": f"Duplicate versionId '{vid}'."})
        if data.get("active") is not False:
            confirmed_errors.append({"file": rel, "code": "ACTIVE_BY_DEFAULT", "message": "Workflow active flag must be false by default."})

        # Secret scan across serialized workflow JSON
        for pat_name, pat in _SECRET_PATTERNS:
            if pat.search(raw):
                security_warnings.append(
                    {"file": rel, "code": "HARDCODED_SECRET", "message": f"Matched potential secret pattern ({pat_name})."}
                )

        # Unique node IDs and names
        node_ids = [n.get("id") for n in nodes]
        node_names = [n.get("name") for n in nodes]
        if len(node_ids) != len(set(node_ids)):
            confirmed_errors.append({"file": rel, "code": "DUPLICATE_NODE_ID", "message": "Duplicate node ID found."})
        if len(node_names) != len(set(node_names)):
            confirmed_errors.append({"file": rel, "code": "DUPLICATE_NODE_NAME", "message": "Duplicate node name found."})
        node_name_set = set(node_names)

        # Inspect each node
        for node in nodes:
            n_name = str(node.get("name", "?"))
            n_type = str(node.get("type", ""))
            parm = node.get("parameters", {}) if isinstance(node.get("parameters"), dict) else {}

            if catalogue is not None and n_type.startswith("n8n-nodes-base.") and n_type not in catalogue:
                confirmed_errors.append(
                    {"file": rel, "code": "UNKNOWN_NODE_TYPE", "message": f"Node '{n_name}' uses unknown type '{n_type}'."}
                )

            # Webhook checks
            if n_type == "n8n-nodes-base.webhook":
                w_path = str(parm.get("path", "")).strip()
                if not w_path:
                    confirmed_errors.append({"file": rel, "code": "EMPTY_WEBHOOK_PATH", "message": f"Webhook '{n_name}' has empty path."})
                else:
                    webhook_paths_seen.setdefault(w_path, []).append(f"{rel}:{n_name}")
                if parm.get("authentication") != "headerAuth":
                    security_warnings.append(
                        {"file": rel, "code": "UNAUTHENTICATED_WEBHOOK", "message": f"Webhook '{n_name}' missing headerAuth."}
                    )

            # Credentials placeholder check
            for cname, cval in (node.get("credentials") or {}).items():
                if isinstance(cval, dict) and cval.get("id") != "REPLACE_AFTER_IMPORT":
                    security_warnings.append(
                        {"file": rel, "code": "REAL_CREDENTIAL_ID", "message": f"Node '{n_name}' credential '{cname}' id is not REPLACE_AFTER_IMPORT."}
                    )

            # Code safety checks
            if "jsCode" in parm:
                js = str(parm["jsCode"])
                for p_name, pat in _UNSAFE_CODE_PATTERNS:
                    if pat.search(js):
                        security_warnings.append(
                            {"file": rel, "code": "UNSAFE_CODE", "message": f"Node '{n_name}' uses restricted JS construct ({p_name})."}
                        )
                if "$getWorkflowStaticData('global')" in js or '$getWorkflowStaticData("global")' in js:
                    info_findings.append(
                        {"file": rel, "code": "EPHEMERAL_STATIC_DATA", "message": f"Node '{n_name}' relies on volatile staticData; pair with persistent DELTA backend state."}
                    )

            # ExecuteWorkflow target check
            if n_type == "n8n-nodes-base.executeWorkflow":
                ref_wf = parm.get("workflowId", {})
                ref_val = ref_wf.get("value") if isinstance(ref_wf, dict) else ref_wf
                if not ref_val or (str(ref_val) not in known_wf_ids and not (root / str(ref_val)).exists()):
                    confirmed_errors.append(
                        {"file": rel, "code": "INVALID_SUBWORKFLOW_REF", "message": f"Node '{n_name}' references missing sub-workflow '{ref_val}'."}
                    )

            # HTTP Request validation
            if n_type == "n8n-nodes-base.httpRequest":
                url_expr = str(parm.get("url", ""))
                method = str(parm.get("method", "GET")).upper()
                opts = parm.get("options", {}) if isinstance(parm.get("options"), dict) else {}
                timeout = opts.get("timeout")
                if timeout is None or not isinstance(timeout, (int, float)) or timeout > 120000:
                    security_warnings.append(
                        {"file": rel, "code": "MISSING_OR_HIGH_TIMEOUT", "message": f"HTTP node '{n_name}' lacks bounded timeout <= 120000ms."}
                    )
                if node.get("retryOnFail") and (not isinstance(node.get("maxTries"), int) or node["maxTries"] > 5):
                    security_warnings.append(
                        {"file": rel, "code": "UNBOUNDED_RETRY", "message": f"HTTP node '{n_name}' retryOnFail exceeds maxTries=5."}
                    )
                if not node.get("retryOnFail"):
                    info_findings.append(
                        {"file": rel, "code": "NO_HTTP_RETRY", "message": f"HTTP node '{n_name}' has retryOnFail disabled."}
                    )
                if node.get("onError") not in {"continueErrorOutput", "continueRegularOutput"}:
                    security_warnings.append(
                        {"file": rel, "code": "MISSING_HTTP_ERROR_BRANCH", "message": f"HTTP node '{n_name}' lacks explicit onError handling."}
                    )
                if "DELTA_API" not in url_expr and not url_expr.startswith("={{"):
                    security_warnings.append(
                        {"file": rel, "code": "EXTERNAL_OR_HARDCODED_URL", "message": f"HTTP node '{n_name}' URL does not reference DELTA API env base URL."}
                    )

                # Verify literal API path against FastAPI OpenAPI routes
                for m in _CANONICAL_API_PATH_RE.finditer(url_expr):
                    api_path = m.group(2)
                    if not _match_openapi_route(api_path, method, openapi_routes):
                        confirmed_errors.append(
                            {
                                "file": rel,
                                "code": "API_CONTRACT_MISMATCH",
                                "message": f"Node '{n_name}' calls '{method} {api_path}' which does not match any OpenAPI route.",
                            }
                        )

        # Connection validation
        for src, mapping in connections.items():
            if src not in node_name_set:
                confirmed_errors.append(
                    {"file": rel, "code": "DANGLING_SOURCE_NODE", "message": f"Connection source '{src}' does not exist in nodes."}
                )
            for branch in (mapping.get("main") or []):
                for link in branch:
                    tgt = link.get("node")
                    if tgt not in node_name_set:
                        confirmed_errors.append(
                            {"file": rel, "code": "MISSING_TARGET_NODE", "message": f"Connection '{src}' -> '{tgt}' points to missing node."}
                        )

        # Reachability / orphan check from trigger nodes
        trigger_types = {
            "n8n-nodes-base.webhook",
            "n8n-nodes-base.telegramTrigger",
            "n8n-nodes-base.scheduleTrigger",
            "n8n-nodes-base.errorTrigger",
            "n8n-nodes-base.executeWorkflowTrigger",
        }
        triggers = [str(n.get("name", "")) for n in nodes if n.get("type") in trigger_types]
        reachable: set[str] = set(triggers)
        queue = list(triggers)
        while queue:
            cur = queue.pop(0)
            for branch in ((connections.get(cur) or {}).get("main") or []):
                for link in branch:
                    tgt = str(link.get("node", ""))
                    if tgt in node_name_set and tgt not in reachable:
                        reachable.add(tgt)
                        queue.append(tgt)
        orphans = sorted(node_name_set - reachable)
        if orphans:
            confirmed_errors.append(
                {
                    "file": rel,
                    "code": "ORPHAN_NODES",
                    "message": f"Disconnected/unreachable nodes found: {orphans}",
                }
            )

        # Reject local-only API URLs in HTTP Request nodes for DELTA_MASTER_WORKFLOW.json
        if wf_path.name == "DELTA_MASTER_WORKFLOW.json":
            for node in nodes:
                if node.get("type") == "n8n-nodes-base.httpRequest":
                    u = str((node.get("parameters") or {}).get("url", ""))
                    if "127.0.0.1" in u or "localhost" in u.lower():
                        security_warnings.append(
                            {
                                "file": rel,
                                "code": "LOCALHOST_API_URL",
                                "message": f"HTTP node '{node.get('name')}' references local-only URL.",
                            }
                        )

        # Feedback loop guard: check actual reachability from -event webhooks to mutating POSTs
        event_webhooks = [
            str(n.get("name", ""))
            for n in nodes
            if n.get("type") == "n8n-nodes-base.webhook"
            and "event" in str((n.get("parameters") or {}).get("path", "")).lower()
        ]
        mutating_post_nodes = {
            str(n.get("name", ""))
            for n in nodes
            if n.get("type") == "n8n-nodes-base.httpRequest"
            and str((n.get("parameters") or {}).get("method", "GET")).upper() == "POST"
            and any(
                p in str((n.get("parameters") or {}).get("url", ""))
                for p in ("/repos/scan", "/dependencies/scan", "/intelligence/correlate")
            )
        }
        if event_webhooks and mutating_post_nodes:
            wh_reachable: set[str] = set(event_webhooks)
            wh_q = list(event_webhooks)
            while wh_q:
                cur = wh_q.pop(0)
                for branch in ((connections.get(cur) or {}).get("main") or []):
                    for link in branch:
                        tgt = str(link.get("node", ""))
                        if tgt not in wh_reachable:
                            wh_reachable.add(tgt)
                            wh_q.append(tgt)
            if wh_reachable & mutating_post_nodes:
                security_warnings.append(
                    {
                        "file": rel,
                        "code": "FEEDBACK_LOOP_RISK",
                        "message": f"Event webhook(s) can reach mutating POST {sorted(wh_reachable & mutating_post_nodes)}.",
                    }
                )

        # Check workflow mentioned in documentation
        if wf_path.name not in all_doc_text:
            info_findings.append(
                {"file": rel, "code": "UNDOCUMENTED_WORKFLOW", "message": f"Workflow filename '{wf_path.name}' not cited in docs/*.md."}
            )

        workflow_results.append(
            {
                "file": rel,
                "name": wf_name,
                "active": data.get("active"),
                "node_count": len(nodes),
                "connection_count": len(connections),
            }
        )

    for wpath, locs in webhook_paths_seen.items():
        if len(locs) > 1:
            confirmed_errors.append(
                {
                    "file": ", ".join(locs),
                    "code": "DUPLICATE_WEBHOOK_PATH",
                    "message": f"Duplicate webhook path '{wpath}' defined in multiple workflows.",
                }
            )

    return {
        "n8n_installed_version": n8n_version,
        "catalogue_verified": catalogue is not None,
        "openapi_route_count": len(openapi_routes),
        "workflows_scanned": len(workflow_results),
        "workflows": workflow_results,
        "summary": {
            "confirmed_errors": len(confirmed_errors),
            "security_warnings": len(security_warnings),
            "version_warnings": len(version_warnings),
            "informational": len(info_findings),
        },
        "confirmed_errors": confirmed_errors,
        "security_warnings": security_warnings,
        "version_warnings": version_warnings,
        "informational": info_findings,
    }


def render_markdown_summary(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# DELTA n8n Workflow Static & Contract Validation Report",
        "",
        f"- **n8n Catalogue**: {'Verified against local n8n ' + str(report['n8n_installed_version']) if report['catalogue_verified'] else 'Incomplete (local n8n catalogue unavailable)'}",
        f"- **Backend OpenAPI Routes Checked**: {report['openapi_route_count']}",
        f"- **Workflows Scanned**: {report['workflows_scanned']}",
        f"- **Confirmed Errors**: {s['confirmed_errors']}",
        f"- **Security Warnings**: {s['security_warnings']}",
        f"- **Version Compatibility Warnings**: {s['version_warnings']}",
        f"- **Informational Findings**: {s['informational']}",
        "",
        "## Scanned Workflows",
        "| File | Name | Active | Nodes | Connections |",
        "| :--- | :--- | :---: | :---: | :---: |",
    ]
    for w in report["workflows"]:
        lines.append(
            f"| `{w['file']}` | {w['name']} | {w['active']} | {w['node_count']} | {w['connection_count']} |"
        )

    for title, key in (
        ("Confirmed Errors", "confirmed_errors"),
        ("Security Warnings", "security_warnings"),
        ("Version Compatibility Warnings", "version_warnings"),
        ("Informational Findings", "informational"),
    ):
        items = report[key]
        lines.append("")
        lines.append(f"## {title} ({len(items)})")
        if not items:
            lines.append("- None.")
        else:
            for item in items:
                lines.append(f"- **[{item['code']}]** `{item['file']}` — {item['message']}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate DELTA n8n workflow JSON files.")
    parser.add_argument("--json-out", type=pathlib.Path, default=None)
    parser.add_argument("--md-out", type=pathlib.Path, default=None)
    args = parser.parse_args(argv)

    report = validate_all_workflows()
    md = render_markdown_summary(report)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md, encoding="utf-8")
    if not args.json_out and not args.md_out:
        print(md)
    return 1 if report["summary"]["confirmed_errors"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())

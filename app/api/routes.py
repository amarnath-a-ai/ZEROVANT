"""Flask API route handlers."""

import hashlib
import re
from contextlib import closing
from time import time

from flask import Blueprint, current_app, g, jsonify, request

from app.api.limiter import (
    GuestGitHubCapacityError,
    GuestGitHubCooldownError,
    defer_guest_github_requests,
    limiter,
    reserve_guest_github_request,
)
from app.api.schemas import ValidationError, validate_scan_request
from app.correlation.chains import CHAIN_DEFINITIONS
from app.ingest.github_client import (
    GitHubAuthError,
    GitHubClient,
    GitHubClientError,
    GitHubRateLimitError,
    GitHubResourceNotFoundError,
    GitHubSSRFError,
    is_workflow_filename,
)
from app.integrations.github import (
    WEBHOOK_MAX_BYTES,
    WEBHOOK_SCAN_LOCK,
    WebhookRepositoryDenied,
    authorize_webhook_repository,
    get_active_token,
    get_webhook_secret,
    list_repository_branches,
    list_user_repositories,
    process_webhook_event,
    verify_github_token,
    verify_webhook_signature,
)
from app.pipeline import IncompleteWorkflowScan, run_scan
from app.rules import default_registry
from app.storage.errors import StorageCapacityError, StorageError
from app.storage.repository import ScanRepository

api_bp = Blueprint("api", __name__)


def get_repository() -> ScanRepository:
    """Retrieve or initialize the ScanRepository instance tied to current_app."""
    if current_app.config["ZEROVANT_MODE"] == "hosted":
        if "scan_repository" not in g:
            g.scan_repository = current_app.extensions["hosted_accounts"].repository_for(g.account_id)
        return g.scan_repository
    if "repository" not in current_app.extensions:
        db_path = current_app.config.get("DATABASE_PATH")
        current_app.extensions["repository"] = ScanRepository(db_path)
    return current_app.extensions["repository"]


@api_bp.before_request
def check_rate_limit():
    """Enforce client IP rate limiting on API endpoints."""
    if not current_app.config.get("RATELIMIT_ENABLED", True):
        return None

    client_ip = request.remote_addr or "unknown"

    limit = current_app.config.get("RATELIMIT_PER_MINUTE", 60)
    window_seconds = current_app.config.get("RATELIMIT_WINDOW_SECONDS", 60)

    allowed, retry_after = limiter.is_allowed(
        client_ip,
        limit=limit,
        window_seconds=window_seconds,
    )
    if not allowed:
        response = jsonify({
            "error": {
                "code": "RATE_LIMIT_EXCEEDED",
                "message": "Too many requests. Please retry after some time.",
            }
        })
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response
    return None


@api_bp.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint for API service monitoring."""
    return jsonify({
        "status": "ok",
        "app": "cicd-auditor",
        "version": "1.0.0",
    }), 200


@api_bp.route("/rules", methods=["GET"])
def list_rules():
    """List static security rules with optional category and tier filtering."""
    category_filter = request.args.get("category", "").strip().lower()
    tier_filter = request.args.get("tier", "").strip().lower()
    if len(category_filter) > 64 or len(tier_filter) > 16:
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Invalid rule filter."}}), 400

    rules = default_registry.list_rules()
    results = []
    for r in rules:
        cat = getattr(r, "category", "general")
        tier = getattr(r, "tier", "core")

        if category_filter and cat.lower() != category_filter:
            continue
        if tier_filter and tier.lower() != tier_filter:
            continue

        results.append({
            "id": r.id,
            "name": r.name,
            "title": r.description.split(".")[0] if r.description else r.name,
            "description": r.description,
            "severity": (
                r.default_severity.value
                if hasattr(r.default_severity, "value")
                else str(r.default_severity)
            ),
            "category": cat,
            "tier": tier,
            "tags": list(r.tags),
        })

    return jsonify({"rules": results, "total": len(results)}), 200


@api_bp.route("/chains", methods=["GET"])
def list_chains():
    """Catalogue of all 10 correlated attack chain definitions with narratives."""
    chains_data = [
        {
            "chain_type": cd.chain_type.value,
            "name": cd.name,
            "required_rules": list(cd.required_rules),
            "secondary_rules": list(cd.secondary_rules),
            "scope": cd.scope,
            "trigger_label": cd.trigger_label,
            "privilege_label": cd.privilege_label,
            "impact_label": cd.impact_label,
            "narrative_template": cd.narrative_template,
        }
        for cd in CHAIN_DEFINITIONS
    ]
    return jsonify({"chains": chains_data, "total": len(chains_data)}), 200


@api_bp.route("/stats", methods=["GET"])
def get_stats():
    """Retrieve holistic dashboard totals, severity distributions, and category breakdowns."""
    repo_mgr = get_repository()
    stats = repo_mgr.get_dashboard_stats()
    return jsonify(stats), 200


@api_bp.route("/scan", methods=["POST"])
def trigger_scan():
    """Trigger a static audit scan (synchronous execution)."""
    return _submit_scan()


@api_bp.get("/workspace-summary")
def workspace_summary():
    if current_app.config["ZEROVANT_MODE"] != "hosted":
        return "", 404
    extensions = current_app.extensions
    account = g.account_id
    monitors = None
    if not current_app.config.get("RENDER_ACCOUNTS_PREVIEW"):
        monitors = extensions["hosted_monitors"].list(account)
    connections = extensions.get("github_app_store")
    remediation = extensions.get("remediation_store")
    return jsonify({
        "connected": len(connections.repositories(account)) if connections else None,
        "monitoring": monitors,
        "pending": remediation.pending(account) if remediation else None,
    })


@api_bp.post("/guest/scan")
def guest_scan():
    """Return a one-time result without making it available through history APIs."""
    if current_app.config["ZEROVANT_MODE"] != "hosted":
        return jsonify({"error": {"code": "NOT_FOUND", "message": "Guest scanning requires hosted mode."}}), 404
    request.max_content_length = 160 * 1024
    with closing(ScanRepository(":memory:", hosted_workspace=True)) as repository:
        return _submit_scan(guest_repository=repository)


@api_bp.post("/guest/extension/scan")
def extension_scan():
    """Run a bounded, stateless public scan for the extension."""
    if (not current_app.config.get("RENDER_EXTENSION_SCAN")
            or "hosted_public_github_oauth" not in current_app.extensions):
        return jsonify({"error": {"code": "NOT_FOUND", "message": "Public extension scanning is unavailable."}}), 404
    request.max_content_length = 2048
    with closing(ScanRepository(":memory:", hosted_workspace=True)) as repository:
        return _submit_scan(guest_repository=repository, extension=True)


def _extension_result(scan):
    findings = [{
        "title": item["title"][:150],
        "severity": item["severity"],
        "file_path": item["file_path"][:145],
        "line_number": item["line_number"],
        "remediation": ((item.get("explanation") or {}).get("how") or "")[:280],
    } for item in scan["findings"][:40]]
    return {
        key: scan.get(key) for key in (
            "repo_url", "commit_sha", "workflow_scope", "workflow_count", "repo_score",
            "risk_level", "finding_count", "severity_distribution",
        )
    } | {"findings": findings}


def _submit_scan(*, guest_repository=None, extension=False):
    if not request.is_json:
        return jsonify({
            "error": {
                "code": "UNSUPPORTED_MEDIA_TYPE",
                "message": "Content-Type must be application/json.",
            }
        }), 415

    data = request.get_json(silent=True)
    if data is None:
        return jsonify({
            "error": {
                "code": "BAD_REQUEST",
                "message": "Malformed JSON payload.",
            }
        }), 400

    if extension and (not isinstance(data, dict) or "repo_url" not in data or data.keys() - {"repo_url", "workflow"}):
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Submit a public repository URL."}}), 400

    yaml_only = current_app.config.get("RENDER_YAML_PREVIEW") or current_app.config.get("RENDER_ACCOUNTS_PREVIEW")
    if yaml_only and (not isinstance(data, dict) or set(data) != {"yaml"}):
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Submit pasted workflow YAML only."}}), 400

    workflow = None
    if current_app.config["ZEROVANT_MODE"] == "hosted" and isinstance(data, dict):
        allowed = {"repo_url", "yaml", "ref", "local_path"}
        if guest_repository is not None:
            allowed.add("workflow")
        if data.keys() - allowed:
            return jsonify({"error": {"code": "BAD_REQUEST", "message": "Unexpected scan field."}}), 400
        if "workflow" in data:
            workflow = data["workflow"]
            if "repo_url" not in data or not is_workflow_filename(workflow):
                return jsonify({"error": {
                    "code": "INVALID_WORKFLOW", "message": "Choose a YAML filename under .github/workflows/.",
                }}), 400

    try:
        validated = validate_scan_request(
            data,
            allow_local_path=guest_repository is None and current_app.config.get("ALLOW_LOCAL_PATH", False),
            max_yaml_size=128 * 1024 if guest_repository else current_app.config["MAX_YAML_SIZE"],
            local_scan_root=current_app.config.get("LOCAL_SCAN_ROOT"),
        )
    except ValidationError as ve:
        return jsonify({"error": {"code": ve.code, "message": ve.message}}), ve.status_code

    public_access = guest_repository is not None or current_app.config.get("RENDER_UNIFIED")
    public_oauth = current_app.extensions.get("hosted_public_github_oauth") if public_access else None
    github_client = (
        GitHubClient.hosted_public(
            current_app.config["HOSTED_GITHUB_EGRESS"],
            guest_budget=reserve_guest_github_request if public_access else None,
            public_oauth=public_oauth,
        )
        if current_app.config["ZEROVANT_MODE"] == "hosted" and validated["source_type"] == "github_repo"
        else None
    )
    try:
        ref = validated.get("ref")
        pinned = {}
        if public_access and github_client is not None:
            if ref is not None and (not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,255}", ref)):
                return jsonify({"error": {"code": "INVALID_REF", "message": "Use a valid GitHub branch or commit reference."}}), 400
            if public_oauth is not None:
                github_client.verify_public_repository(validated["repo_url"])
            commit = github_client.fetch_commit(validated["repo_url"], ref)
            if ref and re.fullmatch(r"[A-Fa-f0-9]{40}", ref) and commit != ref.lower():
                raise GitHubClientError("GitHub did not resolve the requested commit.")
            ref = commit
            pinned = {"commit_sha": commit, "require_complete_source": True}
            if workflow:
                pinned["workflow_snapshot"] = [github_client.fetch_selected_workflow(
                    validated["repo_url"], workflow, commit,
                )]
        scan_id = run_scan(
            source=validated["source"],
            source_type=validated["source_type"],
            repo_url=validated.get("repo_url"),
            ref=ref,
            repository=guest_repository or get_repository(),
            github_client=github_client,
            **pinned,
        )
        if guest_repository is not None:
            scan = guest_repository.get_scan(scan_id)
            scan["workflow_count"] = guest_repository.count_scan_workflows(scan_id)
            if workflow:
                scan["workflow_scope"] = workflow
            response = jsonify({"status": "completed", "scan": _extension_result(scan) if extension else scan})
            response.cache_control.no_store = True
            return response, 200
        return jsonify({
            "scan_id": scan_id,
            "status": "completed",
            "message": "Scan completed successfully.",
        }), 201

    except IncompleteWorkflowScan as exc:
        return jsonify({"error": {"code": "UNPROCESSABLE_ENTITY", "message": str(exc)}}), 422
    except GitHubResourceNotFoundError:
        return jsonify({
            "error": {
                "code": "UPSTREAM_NOT_FOUND",
                "message": "GitHub repository or workflow directory not found.",
            }
        }), 502
    except GitHubRateLimitError as error:
        if not public_access:
            return jsonify({"error": {"code": "UPSTREAM_ERROR", "message": "GitHub request failed."}}), 502
        primary_reset = error.reset_timestamp if error.remaining == 0 else None
        if error.retry_after is not None or primary_reset is not None:
            delay = max(1, error.retry_after or 0, (primary_reset or 0) - int(time()))
        else:
            delay = 60
        if isinstance(error, GuestGitHubCapacityError):
            code = "GITHUB_BUDGET_EXHAUSTED"
            message = "ZEROVANT's shared GitHub request budget is exhausted."
            current_app.logger.warning("Guest GitHub budget exhausted; retry_after=%d", delay)
        elif isinstance(error, GuestGitHubCooldownError):
            code = "GITHUB_UPSTREAM_COOLDOWN"
            message = "GitHub's rate-limit cooldown is still in effect."
        else:
            code = {
                "primary": "GITHUB_PRIMARY_RATE_LIMIT",
                "secondary": "GITHUB_SECONDARY_RATE_LIMIT",
            }.get(error.limit_kind, "GITHUB_RATE_LIMIT")
            message = "GitHub is temporarily limiting public repository scans."
            if error.limit_kind or error.status_code == 429 or error.retry_after is not None or primary_reset is not None:
                defer_guest_github_requests(delay)
            current_app.logger.warning(
                "Guest GitHub response limited; source=%s classification=%s status=%s "
                "limit=%s used=%s remaining=%s reset=%s upstream_retry_after=%s retry_after=%d",
                error.source, error.limit_kind or "unclassified", error.status_code,
                error.limit, error.used, error.remaining, error.reset_timestamp, error.retry_after, delay,
            )
        response = jsonify({"error": {"code": code, "message": f"{message} You can still scan pasted YAML."}})
        response.headers["Retry-After"] = str(delay)
        response.cache_control.no_store = True
        return response, 503
    except GitHubClientError as error:
        if public_oauth is not None and isinstance(error, GitHubAuthError):
            current_app.logger.warning("GitHub public OAuth authentication or quota verification failed.")
            response = jsonify({"error": {
                "code": "GITHUB_PUBLIC_AUTH_UNAVAILABLE",
                "message": "Public GitHub scans are temporarily unavailable. You can still scan pasted YAML.",
            }})
            response.cache_control.no_store = True
            return response, 503
        return jsonify({
            "error": {
                "code": "UPSTREAM_ERROR",
                "message": "GitHub request failed.",
            }
        }), 502
    except StorageCapacityError:
        return jsonify({
            "error": {"code": "STORAGE_CAPACITY", "message": "The storage limit was reached. Contact the operator."},
        }), 507
    except StorageError:
        if current_app.extensions.get("hosted_readiness"):
            raise
        current_app.logger.error("Storage error during scan.")
        return jsonify({
            "error": {
                "code": "STORAGE_ERROR",
                "message": "Database error while storing scan results.",
            }
        }), 500
    except Exception:
        current_app.logger.error("Unexpected scan failure.")
        return jsonify({
            "error": {
                "code": "INTERNAL_SERVER_ERROR",
                "message": "An unexpected error occurred during scan execution.",
            }
        }), 500
    finally:
        if github_client is not None:
            github_client.session.close()


@api_bp.route("/scans/<scan_id>", methods=["GET"])
def get_scan(scan_id: str):
    """Retrieve full scan details, findings, attack chains, and explanations."""
    if len(scan_id) > 128:
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Invalid scan identifier."}}), 400
    repo_mgr = get_repository()
    scan = repo_mgr.get_scan(scan_id)
    if not scan:
        return jsonify({
            "error": {
                "code": "NOT_FOUND",
                "message": "Scan not found.",
            }
        }), 404

    # Sort findings by base_score descending, then line_number ascending
    scan["findings"].sort(
        key=lambda f: (-float(f.get("base_score", 0.0)), int(f.get("line_number", 0)))
    )

    return jsonify(scan), 200


@api_bp.get("/scans/<scan_id>/export/<kind>")
def export_scan(scan_id, kind):
    """Download an authorized stored scan. Markdown is served as an attachment."""
    types = {"json": "application/json", "sarif": "application/sarif+json", "markdown": "text/markdown"}
    if kind not in types or not 1 <= len(scan_id) <= 128:
        return "", 404
    scan = get_repository().get_scan(scan_id)
    if scan is None:
        return "", 404

    if kind == "sarif":
        from app.action_scan import sarif_report

        findings = [{"rule_id": item["rule_id"], "severity": item["severity"],
                     "file": item["file_path"], "line": item["line_number"]} for item in scan["findings"]]
        response = jsonify(sarif_report({"findings": findings}))
    elif kind == "markdown":
        lines = ["# ZEROVANT scan summary", "",
                 f"- Repository risk: **{scan['repo_score']:.2f}/100** (lower is safer)",
                 f"- Findings: {len(scan['findings'])} · Chains: {len(scan['chains'])}"]
        if re.fullmatch(r"[0-9a-f]{40}", scan["commit_sha"] or ""):
            lines.append(f"- Commit: `{scan['commit_sha']}`")
        lines += ["", "## Findings by rule", ""]
        for rule in default_registry.list_rules():
            count = sum(item["rule_id"] == rule.id for item in scan["findings"])
            if count:
                lines.append(f"- {rule.id}: {count}")
        response = current_app.response_class("\n".join(lines) + "\n")
    else:
        response = jsonify(scan)
    response.mimetype = types[kind]
    suffix = "md" if kind == "markdown" else kind
    response.headers["Content-Disposition"] = f'attachment; filename="zerovant-scan.{suffix}"'
    response.headers["Cache-Control"] = "no-store"
    return response


@api_bp.route("/repos", methods=["GET"])
def list_repos():
    """List registered repositories with summary statistics and scan counts."""
    try:
        limit = min(int(request.args.get("limit", 50)), 100)
        offset = max(int(request.args.get("offset", 0)), 0)
        if limit < 1 or offset > 1_000_000:
            raise ValueError
    except ValueError:
        return jsonify({
            "error": {
                "code": "BAD_REQUEST",
                "message": "Query parameters 'limit' and 'offset' must be valid integers.",
            }
        }), 400

    repo_mgr = get_repository()
    repos = repo_mgr.list_repos(limit=limit, offset=offset)
    if store := current_app.extensions.get("github_app_store"):
        connected = {f"github-app:{row['id']}": row for row in store.repositories(g.account_id)}
        for repo in repos:
            if grant := connected.get(repo["name"]):
                repo["connection"] = "private" if grant["private"] else "public"
    return jsonify({"repos": repos, "total": len(repos)}), 200


@api_bp.route("/repos/<repo_id>/history", methods=["GET"])
def get_repo_history(repo_id: str):
    """Retrieve chronological scan history for a repository."""
    try:
        limit = min(int(request.args.get("limit", 50)), 100)
        if limit < 1 or len(repo_id) > 128:
            raise ValueError
    except ValueError:
        return jsonify({
            "error": {
                "code": "BAD_REQUEST",
                "message": "Query parameter 'limit' must be an integer.",
            }
        }), 400

    repo_mgr = get_repository()
    repo = repo_mgr.get_repo(repo_id)
    if not repo:
        return jsonify({
            "error": {
                "code": "NOT_FOUND",
                "message": "Repository not found.",
            }
        }), 404

    history = repo_mgr.get_history(repo_id, limit=limit)
    return jsonify({
        "repo_id": repo_id,
        "repo_name": repo["name"],
        "repo_url": repo["url"],
        "history": history,
        "total": len(history),
    }), 200


@api_bp.route("/repos/<repo_id>/compare", methods=["GET"])
def compare_repo_scans(repo_id: str):
    """Compare two scans belonging to the given repository (a=baseline, b=target)."""
    scan_a_id = request.args.get("a", "").strip()
    scan_b_id = request.args.get("b", "").strip()
    if max(len(repo_id), len(scan_a_id), len(scan_b_id)) > 128:
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Invalid comparison identifier."}}), 400

    if not scan_a_id or not scan_b_id:
        return jsonify({
            "error": {
                "code": "MISSING_COMPARISON_TARGETS",
                "message": "Both query parameters 'a' (baseline scan ID) and 'b' (target scan ID) are required.",
            }
        }), 400

    repo_mgr = get_repository()
    repo = repo_mgr.get_repo(repo_id)
    if not repo:
        return jsonify({
            "error": {
                "code": "NOT_FOUND",
                "message": "Repository not found.",
            }
        }), 404

    scan_a = repo_mgr.get_scan(scan_a_id)
    if not scan_a:
        return jsonify({
            "error": {
                "code": "NOT_FOUND",
                "message": "Baseline scan not found.",
            }
        }), 404

    scan_b = repo_mgr.get_scan(scan_b_id)
    if not scan_b:
        return jsonify({
            "error": {
                "code": "NOT_FOUND",
                "message": "Target scan not found.",
            }
        }), 404

    # Enforce that both scans belong to this repository
    if scan_a["repo_id"] != repo_id or scan_b["repo_id"] != repo_id:
        return jsonify({
            "error": {
                "code": "CROSS_REPO_COMPARISON_NOT_ALLOWED",
                "message": "Both comparison scans must belong to the specified repository.",
            }
        }), 400

    diff = repo_mgr.compare_scans(scan_a_id, scan_b_id)
    return jsonify(diff), 200


# =============================================================================
# GitHub Integration Endpoints (Stage 1 & Stage 3)
# =============================================================================

@api_bp.route("/integrations/github/status", methods=["GET"])
def github_integration_status():
    """Report whether the operator supplied server-side configuration."""
    return jsonify({"configured": bool(get_active_token()), "authenticated": False, "user": None})


@api_bp.route("/integrations/github/connect", methods=["POST"])
def github_connect_token():
    """Test the server-configured GitHub credential without accepting one over HTTP."""
    if request.get_data():
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Send an empty request body."}}), 400
    try:
        return jsonify({"status": "connected", "user": verify_github_token()})
    except GitHubAuthError:
        return jsonify({"error": {"code": "AUTH_FAILED", "message": "GitHub authentication unavailable."}}), 401
    except GitHubClientError:
        return jsonify({"error": {"code": "UPSTREAM_ERROR", "message": "GitHub request failed."}}), 502


@api_bp.route("/integrations/github/repos", methods=["GET"])
def github_list_repos():
    """List repositories accessible to the configured GitHub token."""
    limit = request.args.get("limit", default=30, type=int)
    if not 1 <= limit <= 100 or ("limit" in request.args and request.args.get("limit", type=int) is None):
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Limit must be between 1 and 100."}}), 400
    try:
        repos = list_user_repositories(limit=limit)
        return jsonify({"repos": repos, "total": len(repos)})
    except GitHubAuthError:
        return jsonify({"error": {"code": "AUTH_REQUIRED", "message": "GitHub authentication unavailable."}}), 401
    except GitHubClientError:
        return jsonify({"error": {"code": "UPSTREAM_ERROR", "message": "GitHub request failed."}}), 502


@api_bp.route("/integrations/github/repos/<owner>/<repo>/branches", methods=["GET"])
def github_repo_branches(owner: str, repo: str):
    """List git branches for a specific repository."""
    try:
        branches = list_repository_branches(owner=owner, repo=repo)
        return jsonify({"branches": branches, "total": len(branches)})
    except GitHubSSRFError:
        return jsonify({"error": {"code": "INVALID_IDENTIFIER", "message": "Invalid GitHub identifier."}}), 400
    except GitHubResourceNotFoundError:
        return jsonify({"error": {"code": "NOT_FOUND", "message": "GitHub repository not found."}}), 404
    except GitHubClientError:
        return jsonify({"error": {"code": "UPSTREAM_ERROR", "message": "GitHub request failed."}}), 502


@api_bp.route("/integrations/github/webhook", methods=["POST"])
def github_webhook_receiver():
    """Authenticate the exact body and claim it before doing scan work."""
    request.max_content_length = min(request.max_content_length or WEBHOOK_MAX_BYTES, WEBHOOK_MAX_BYTES)
    secret = get_webhook_secret()
    if not secret:
        return jsonify({"error": {"code": "WEBHOOK_DISABLED", "message": "Webhook is not configured."}}), 503

    raw_body = request.get_data(cache=True)
    signature = request.headers.get("X-Hub-Signature-256")
    if not verify_webhook_signature(raw_body, signature, secret):
        return jsonify({"error": {"code": "INVALID_SIGNATURE", "message": "HMAC signature mismatch."}}), 401

    event_type = request.headers.get("X-GitHub-Event", "")
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Expected a JSON object."}}), 400
    if event_type == "ping":
        return jsonify({"status": "pong"})
    if event_type not in ("push", "pull_request"):
        return jsonify({"status": "ignored"})

    try:
        slug = authorize_webhook_repository(payload)
    except WebhookRepositoryDenied as exc:
        return jsonify({"error": {"code": "REPOSITORY_NOT_ALLOWED", "message": str(exc)}}), 403
    except ValueError:
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Invalid webhook repository."}}), 400

    if not WEBHOOK_SCAN_LOCK.acquire(blocking=False):
        return jsonify({"error": {"code": "WEBHOOK_BUSY", "message": "Another webhook is processing."}}), 429
    try:
        repo = get_repository()
        digest = hashlib.sha256(raw_body).hexdigest()
        result = repo.claim_webhook(digest)
        if result == "duplicate":
            return jsonify({"status": "duplicate"})
        if result == "full":
            return jsonify({"error": {"code": "WEBHOOK_CAPACITY", "message": "Webhook storage is full."}}), 503
        return jsonify(process_webhook_event(event_type, payload, repo, slug=slug))
    except IncompleteWorkflowScan as exc:
        return jsonify({"error": {"code": "UNPROCESSABLE_ENTITY", "message": str(exc)}}), 422
    except ValueError:
        return jsonify({"error": {"code": "BAD_REQUEST", "message": "Invalid webhook metadata."}}), 400
    except GitHubClientError:
        return jsonify({"error": {"code": "UPSTREAM_ERROR", "message": "GitHub request failed."}}), 502
    except StorageError:
        return jsonify({"error": {"code": "WEBHOOK_PROCESSING_FAILED", "message": "Webhook scan failed."}}), 500
    finally:
        WEBHOOK_SCAN_LOCK.release()


"""Flask application factory."""

import os
import sqlite3
from contextlib import closing
from typing import Any

from flask import Flask, g, jsonify, render_template, request

from app.config import config_by_name
from app.storage.db import get_db_connection
from app.storage.errors import StorageError


class AuditorApp(Flask):
    def log_exception(self, exc_info):
        """Log unexpected request failures without upstream or user-supplied content."""
        self.logger.error("Unhandled request failure.")


def create_app(config_name: str | None = None, test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure an instance of the Flask application."""
    app = AuditorApp(
        __name__,
        template_folder="web/templates",
        static_folder="web/static",
    )

    resolved_config = config_name or os.environ.get("FLASK_ENV", "production")
    app_config = config_by_name.get(resolved_config, config_by_name["production"])
    app.config.from_object(app_config)
    app.config.update(
        ZEROVANT_MODE=os.environ.get("ZEROVANT_MODE", "local"),
        PUBLIC_ORIGIN=os.environ.get("ZEROVANT_PUBLIC_ORIGIN", ""),
        HOSTED_DATA_DIR=os.environ.get("ZEROVANT_DATA_DIR", ""),
        HOSTED_DATABASE_URL=os.environ.get("ZEROVANT_DATABASE_URL", ""),
        HOSTED_STORAGE=os.environ.get("ZEROVANT_HOSTED_STORAGE", ""),
        HOSTED_GITHUB_EGRESS=os.environ.get("ZEROVANT_GITHUB_EGRESS", "direct"),
    )
    if test_config:
        app.config.update(test_config)
    app.config["RENDER_STATELESS_PREVIEW"] = (
        app.config.get("RENDER_YAML_PREVIEW") or app.config.get("RENDER_REPOSITORY_PREVIEW")
    )

    # Register blueprints
    from app.api.routes import api_bp
    from app.correlation.chains import CHAIN_DEFINITIONS
    from app.rules import default_registry

    app.register_blueprint(api_bp, url_prefix="/api")
    mode = app.config["ZEROVANT_MODE"]
    if mode == "hosted":
        from app.web.hosted import register_hosted

        register_hosted(app)
    elif mode != "local":
        raise RuntimeError("ZEROVANT_MODE must be local or hosted.")
    else:
        app.config.pop("HOSTED_DATABASE_URL")
        if app.config["HOSTED_STORAGE"] == "postgresql":
            raise RuntimeError("PostgreSQL web storage requires ZEROVANT_MODE=hosted.")

    @app.before_request
    def log_request_info():
        endpoint = request.endpoint or "unmatched"
        app.logger.info(
            "API Request: %s %s bytes=%s",
            request.method, endpoint, request.content_length,
        )

    # Security headers and response logging on every response
    @app.after_request
    def set_security_headers_and_log(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        app.logger.info(
            "API Response: %s %s -> %d",
            request.method,
            request.endpoint or "unmatched",
            response.status_code,
        )
        return response

    # Global standardized error handlers
    @app.errorhandler(400)
    def bad_request(exc):
        msg = getattr(exc, "description", "Bad Request")
        return jsonify({"error": {"code": "BAD_REQUEST", "message": msg}}), 400

    @app.errorhandler(404)
    def not_found(exc):
        msg = getattr(exc, "description", "Resource Not Found")
        return jsonify({"error": {"code": "NOT_FOUND", "message": msg}}), 404

    @app.errorhandler(413)
    def payload_too_large(exc):
        return jsonify({
            "error": {
                "code": "PAYLOAD_TOO_LARGE",
                "message": "Request payload exceeds maximum permitted size.",
            }
        }), 413

    @app.errorhandler(415)
    def unsupported_media_type(exc):
        return jsonify({
            "error": {
                "code": "UNSUPPORTED_MEDIA_TYPE",
                "message": "Content-Type must be application/json.",
            }
        }), 415

    @app.errorhandler(422)
    def unprocessable_entity(exc):
        msg = getattr(exc, "description", "Unprocessable Entity")
        return jsonify({"error": {"code": "UNPROCESSABLE_ENTITY", "message": msg}}), 422

    @app.errorhandler(429)
    def rate_limit_exceeded(exc):
        return jsonify({
            "error": {
                "code": "RATE_LIMIT_EXCEEDED",
                "message": "Too many requests. Please retry after some time.",
            }
        }), 429

    @app.errorhandler(500)
    def internal_server_error(exc):
        return jsonify({
            "error": {
                "code": "INTERNAL_SERVER_ERROR",
                "message": "An unexpected internal server error occurred.",
            }
        }), 500

    @app.errorhandler(StorageError)
    def storage_unavailable(_exc):
        app.logger.warning("Storage operation failed.")
        return jsonify({"error": {"code": "STORAGE_UNAVAILABLE", "message": "Storage is unavailable."}}), 503

    @app.route("/")
    def home():
        preview = app.config.get("RENDER_STATELESS_PREVIEW")
        if mode == "hosted" and (preview or request.headers.get("Accept") != "application/json"):
            return render_template(
                "public_landing.html", hosted_mode=True, signed_in=bool(g.get("account_id")),
                rule_count=len(default_registry.list_rules()), chain_count=len(CHAIN_DEFINITIONS),
            )
        return index()

    @app.route("/workspace")
    def index():
        if request.headers.get("Accept") == "application/json":
            return jsonify({
                "app": "CI/CD Pipeline Security Auditor",
                "status": "online",
                "api_documentation": "/api/health",
            }), 200
        app_store = app.extensions.get("github_app_store")
        return render_template(
            "index.html", rule_count=len(default_registry.list_rules()), chain_count=len(CHAIN_DEFINITIONS),
            hosted_mode=mode == "hosted",
            external_auth=bool(app.extensions.get("hosted_identity")),
            github_app_enabled=bool(app.extensions.get("github_app")),
            validated_remediation_enabled="remediation_store" in app.extensions,
            monitor_repositories=app_store.repositories(g.account_id) if app_store else [],
            postgres_monitors="hosted_readiness" in app.extensions,
        )

    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "app": "cicd-auditor"}), 200

    @app.route("/ready")
    def ready():
        if app.config.get("RENDER_STATELESS_PREVIEW"):
            return jsonify({"status": "ready"}), 200
        if probe := app.extensions.get("hosted_readiness"):
            try:
                probe()
            except StorageError:
                return jsonify({"status": "unavailable"}), 503
            return jsonify({"status": "ready"}), 200
        accounts = app.extensions.get("hosted_accounts")
        database = accounts.db_path if accounts else app.config["DATABASE_PATH"]
        try:
            with closing(get_db_connection(database)) as conn:
                conn.execute("PRAGMA schema_version").fetchone()
        except (OSError, sqlite3.Error, StorageError):
            return jsonify({"status": "unavailable"}), 503
        return jsonify({"status": "ready"}), 200

    return app

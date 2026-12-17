"""Explicit WSGI entry point. The built-in Flask server remains for local development."""

import os
import re

from app import create_app

if os.environ.get("ZEROVANT_MODE") not in {"local", "hosted"}:
    raise RuntimeError("Set ZEROVANT_MODE to local or hosted before starting WSGI.")

render_service = os.environ.get("RENDER") == "true"
preview = os.environ.get("ZEROVANT_RENDER_PREVIEW", "")
yaml_preview = preview == "yaml"
repository_global = preview == "repositories-global"
repository_preview = preview == "repositories" or repository_global
accounts_preview = preview == "accounts"
unified = preview == "unified"
extension_scan = os.environ.get("ZEROVANT_RENDER_EXTENSION_SCAN", "0")
if extension_scan not in {"0", "1"} or (extension_scan == "1" and not (render_service and (repository_global or unified))):
    raise RuntimeError("Extension scanning requires the global Render repository preview.")
if preview and not (render_service and (yaml_preview or repository_preview or accounts_preview or unified)):
    raise RuntimeError("The preview requires an explicitly configured Render service.")
if render_service:
    hostname = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "")
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*\.onrender\.com", hostname):
        raise RuntimeError("A provider-issued Render hostname is required.")
    required = {
        "ZEROVANT_MODE": "hosted",
        "ZEROVANT_HOSTED_STORAGE": "postgresql",
        "ZEROVANT_HOSTED_AUTH": "supabase",
        "ZEROVANT_PUBLIC_ORIGIN": f"https://{hostname}",
    }
    for setting, expected in required.items():
        if os.environ.get(setting) != expected:
            raise RuntimeError(f"Invalid public deployment setting: {setting}.")
    forbidden = ("ZEROVANT_MIGRATION_DATABASE_URL", "GITHUB_TOKEN", "ANTHROPIC_API_KEY",
                 "GUNICORN_CMD_ARGS", "ZEROVANT_DATA_DIR")
    if any(os.environ.get(setting) for setting in forbidden):
        raise RuntimeError("Remove operator-only credentials and overrides from the public service.")
    if os.environ.get("ZEROVANT_TRUSTED_PROXY_IPS", "").strip():
        raise RuntimeError("Render requires an empty TLS proxy peer list.")
    if (accounts_preview or repository_preview) and any(
        value for key, value in os.environ.items()
        if key.startswith("ZEROVANT_GITHUB_APP_") or key in {
            "GITHUB_WEBHOOK_SECRET", "ZEROVANT_HOSTED_WEBHOOK_SECRET", "ZEROVANT_MONITOR_TICK_SECRET",
        }
    ):
        raise RuntimeError("GitHub App and monitoring credentials must be absent from the selected preview.")
    if (repository_preview or unified) and os.environ.get("ZEROVANT_GITHUB_EGRESS", "direct") != "direct":
        raise RuntimeError("The Render repository preview requires anonymous direct GitHub egress.")

app = create_app("production", {
    "RENDER_FREE_PILOT": render_service,
    "RESTRICTED_PILOT": render_service and not preview,
    "RENDER_EDGE_PROBES": render_service and not preview,
    "RENDER_YAML_PREVIEW": yaml_preview,
    "RENDER_REPOSITORY_PREVIEW": repository_preview,
    "RENDER_REPOSITORY_GLOBAL": repository_global or unified,
    "RENDER_UNIFIED": unified,
    "RENDER_EXTENSION_SCAN": extension_scan == "1",
    "RENDER_REPOSITORY_PEERS": os.environ.get("ZEROVANT_RENDER_REPOSITORY_PEERS", ""),
    "RENDER_ACCOUNTS_PREVIEW": accounts_preview,
})
application = app

if accounts_preview or unified:
    def application(environ, start_response):
        # Render Free exposes this listener only through its TLS-terminating
        # edge. Bind that deployment invariant to the exact provider host.
        # Gunicorn trusts no forwarding headers on Render.
        if environ.get("HTTP_HOST") == hostname:
            environ["wsgi.url_scheme"] = "https"
        return app(environ, start_response)

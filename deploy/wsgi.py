"""Explicit WSGI entry point. The built-in Flask server remains for local development."""

import os
import re

from app import create_app

if os.environ.get("ZEROVANT_MODE") not in {"local", "hosted"}:
    raise RuntimeError("Set ZEROVANT_MODE to local or hosted before starting WSGI.")

render_service = os.environ.get("RENDER") == "true"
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
    if not os.environ.get("ZEROVANT_TRUSTED_PROXY_IPS", "").strip():
        raise RuntimeError("Configure the verified TLS proxy peers before starting the public service.")

application = create_app("production", {"RENDER_FREE_PILOT": render_service})

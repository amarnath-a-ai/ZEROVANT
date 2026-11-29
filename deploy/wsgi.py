"""Explicit WSGI entry point. The built-in Flask server remains for local development."""

import os

from app import create_app

if os.environ.get("ZEROVANT_MODE") not in {"local", "hosted"}:
    raise RuntimeError("Set ZEROVANT_MODE to local or hosted before starting WSGI.")

application = create_app("production")

"""WSGI entry point for a PythonAnywhere-hosted, HTTPS-only pilot."""

import os
from pathlib import Path

from dotenv import load_dotenv

from app import create_app

settings = Path(os.environ.get("ZEROVANT_HOSTED_ENV", Path.home() / ".config" / "zerovant" / "hosted.env"))
if settings.exists():
    if settings.is_symlink() or not settings.is_file() or (os.name == "posix" and settings.stat().st_mode & 0o077):
        raise RuntimeError("Hosted environment file must be a private regular file.")
    load_dotenv(settings, interpolate=False)

if os.environ.get("ZEROVANT_MODE") != "hosted":
    raise RuntimeError("The hosted WSGI entry point requires ZEROVANT_MODE=hosted.")

application = create_app("production")

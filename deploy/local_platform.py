"""Loopback-only Windows staging with the existing WSL PostgreSQL container."""

import datetime as dt
import ipaddress
import json
import logging
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REPO = Path(__file__).resolve().parent.parent
ROOT = Path(os.environ["LOCALAPPDATA"]) / "ZEROVANT" / "app-registration"
HERE = ROOT / "phase8-local"
NAME = "zerovant-phase8-db"
PORT = 55486
DB = "zerovant_phase8"
ORIGIN = "https://localhost:5086"
sys.path.insert(0, str(REPO))
os.chdir(REPO)


def podman(*args, data=None, capture=True):
    return subprocess.run(
        ["wsl.exe", "-d", "Ubuntu", "--", "podman", *args], input=data,
        capture_output=capture, check=False, timeout=120,
    )


def checked(*args, data=None):
    result = podman(*args, data=data)
    if result.returncode:
        raise RuntimeError(f"Local Podman {args[0]} failed.")
    return result.stdout


def psql(sql):
    checked("exec", "-i", NAME, "psql", "-X", "-v", "ON_ERROR_STOP=1",
            "-U", "postgres", "-d", "postgres", "-p", str(PORT), data=sql.encode())


def load_db():
    path = HERE / "database.json"
    if not path.exists():
        path.write_text(json.dumps({name: secrets.token_hex(24) for name in ("bootstrap", "migration", "runtime")}))
    values = json.loads(path.read_text())
    if set(values) != {"bootstrap", "migration", "runtime"} or any(
        not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{48}", value)
        for value in values.values()
    ):
        raise RuntimeError("The protected local database credentials are invalid.")
    return values


def dsn(role):
    return f"postgresql+psycopg://zv_{role}:{load_db()[role]}@127.0.0.1:{PORT}/{DB}"


def check_container():
    label = checked("inspect", "--format", '{{index .Config.Labels "project"}}', NAME).decode().strip()
    if label != "zerovant-phase8":
        raise RuntimeError("The database container name belongs to an unrelated project.")


def stop():
    if podman("container", "exists", NAME).returncode == 0:
        check_container()
        checked("stop", NAME)


def setup():
    values = load_db()
    exists = podman("container", "exists", NAME).returncode
    if exists == 1:
        if podman("secret", "exists", NAME).returncode == 1:
            checked("secret", "create", NAME, "-", data=values["bootstrap"].encode())
        checked("run", "-d", "--name", NAME, "--label", "project=zerovant-phase8", "--pull=never",
                "--network=host", "-v", f"{NAME}:/var/lib/postgresql/data",
                "--secret", f"{NAME},target=postgres-password",
                "-e", "POSTGRES_PASSWORD_FILE=/run/secrets/postgres-password", "docker.io/library/postgres:17",
                "postgres", "-c", "listen_addresses=127.0.0.1", "-c", f"port={PORT}")
    elif exists == 0:
        check_container()
        checked("start", NAME)
    else:
        raise RuntimeError("Start Ubuntu WSL with Podman available, then retry.")
    for attempt in range(40):
        try:
            psql("SELECT 1;")
            break
        except RuntimeError:
            if attempt == 39:
                raise
            time.sleep(1)
    psql(f"""
SELECT 'CREATE ROLE zerovant_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='zerovant_runtime') \\gexec
SELECT 'CREATE ROLE zv_migration LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD ''{values["migration"]}'''
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='zv_migration') \\gexec
SELECT 'CREATE ROLE zv_runtime LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD ''{values["runtime"]}'''
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='zv_runtime') \\gexec
GRANT zerovant_runtime TO zv_runtime;
SELECT 'CREATE DATABASE {DB} OWNER zv_migration'
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname='{DB}') \\gexec
""")
    env = dict(os.environ, ZEROVANT_MIGRATION_DATABASE_URL=dsn("migration"))
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], env=env, check=True)
    certificate()
    print("Local PostgreSQL is ready with current migrations and a restricted runtime login.")


def certificate():
    crt, pem = HERE / "localhost.crt", HERE / "localhost-tls.key"
    if crt.exists() and pem.exists():
        cert = x509.load_pem_x509_certificate(crt.read_bytes())
        if cert.not_valid_after_utc > dt.datetime.now(dt.UTC):
            return
        raise RuntimeError("The local HTTPS certificate expired. Confirm replacement before rotating it.")
    if crt.exists() or pem.exists():
        raise RuntimeError("The local HTTPS certificate and key must be configured together.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
            ]), critical=False).sign(key, hashes.SHA256()))
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def env_for():
    for key in tuple(os.environ):
        if key.startswith("ZEROVANT_") or key in {"GITHUB_TOKEN", "ANTHROPIC_API_KEY", "DATABASE_PATH", "SECRET_KEY", "FLASK_DEBUG"}:
            os.environ.pop(key, None)
    config_file = ROOT / "runtime.json"
    if config_file.is_file():
        config = json.loads(config_file.read_text(encoding="utf-8-sig"))
        os.environ.update({k: str(v) for k, v in config.items() if k.startswith("ZEROVANT_GITHUB_APP_")})
    os.environ.update(ZEROVANT_MODE="hosted", ZEROVANT_HOSTED_AUTH="operator",
                      ZEROVANT_PUBLIC_ORIGIN=ORIGIN, ZEROVANT_HOSTED_STORAGE="postgresql",
                      ZEROVANT_DATABASE_URL=dsn("runtime"))

def serve():
    env_for()
    from app import create_app
    app = create_app()
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    cert = (str(HERE / "localhost.crt"), str(HERE / "localhost-tls.key"))
    app.run(host="127.0.0.1", port=5086, debug=False, ssl_context=cert)


def health():
    import requests

    session = requests.Session()
    session.trust_env = False
    for _ in range(24):
        try:
            for path in ("/health", "/ready"):
                response = session.get(ORIGIN + path, timeout=2, verify=str(HERE / "localhost.crt"))
                response.raise_for_status()
            print(f"{ORIGIN}/health HTTP 200")
            print(f"{ORIGIN}/ready HTTP 200")
            return
        except requests.RequestException:
            time.sleep(0.5)
    raise RuntimeError("Local HTTPS readiness failed. Inspect the protected startup logs.")


def monitor():
    env_for()
    from flask.cli import ScriptInfo

    from app import create_app
    create_app().cli.main(args=["monitor-due", "--limit", "1"], obj=ScriptInfo(create_app=create_app))


def account(arguments):
    os.environ["ZEROVANT_MIGRATION_DATABASE_URL"] = dsn("migration")
    from app.storage.postgres_admin import main
    main(args=arguments)


if __name__ == "__main__":
    command = sys.argv[1]
    if command == "setup":
        setup()
    elif command == "stop":
        stop()
    elif command == "account":
        account(sys.argv[2:])
    elif command == "monitor":
        monitor()
    elif command == "serve":
        serve()
    elif command == "health":
        health()
    else:
        raise SystemExit("Unknown local launcher command.")

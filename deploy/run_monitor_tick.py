"""Send an authenticated scheduler tick without logging the body or signature."""

import hashlib
import hmac
import http.client
import json
import os
import time
from urllib.parse import urlsplit

CALLBACK_PATH = "/api/monitoring/worker"
CONFIG_ERROR = "Configure an HTTPS monitor worker URL and a dedicated scheduler secret."


def main() -> int:
    try:
        endpoint = urlsplit(os.environ.get("ZEROVANT_TICK_URL", ""))
        port = endpoint.port
    except ValueError:
        raise SystemExit(CONFIG_ERROR) from None
    secret = os.environ.get("ZEROVANT_MONITOR_TICK_SECRET", "").encode("utf-8")
    if (
        endpoint.scheme != "https"
        or not endpoint.hostname
        or endpoint.username is not None
        or endpoint.password is not None
        or endpoint.path != CALLBACK_PATH
        or endpoint.query
        or endpoint.fragment
        or len(secret) < 32
    ):
        raise SystemExit(CONFIG_ERROR)

    body = json.dumps({"issued_at": int(time.time())}, separators=(",", ":")).encode("utf-8")
    signature = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    client = http.client.HTTPSConnection(endpoint.hostname, port, timeout=60)
    try:
        client.request("POST", CALLBACK_PATH, body=body, headers={
            "Content-Type": "application/json",
            "X-Zerovant-Signature-256": signature,
        })
        status = client.getresponse().status
    except (OSError, http.client.HTTPException):
        raise SystemExit("Monitor worker connection failed.") from None
    finally:
        client.close()

    print(f"Monitor worker HTTP {status}.")
    return 0 if status in (200, 202) else 1


if __name__ == "__main__":
    raise SystemExit(main())

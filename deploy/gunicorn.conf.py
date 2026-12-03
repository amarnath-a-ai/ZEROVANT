"""Bounded single-process configuration for the Flask WSGI service."""

import os
from ipaddress import ip_address

bind = os.environ.get("ZEROVANT_BIND", "127.0.0.1:8000")
workers = 1
threads = 2
timeout = 60
graceful_timeout = 30
accesslog = None
errorlog = "-"
control_socket_disable = True
try:
    forwarded_allow_ips = ",".join(
        str(ip_address(peer.strip()))
        for peer in os.environ.get("ZEROVANT_TRUSTED_PROXY_IPS", "").split(",") if peer.strip()
    )
except ValueError:
    raise RuntimeError("ZEROVANT_TRUSTED_PROXY_IPS must contain only IP addresses.") from None
secure_scheme_headers = {"X-FORWARDED-PROTO": "https"}
if os.environ.get("RENDER") == "true":
    forwarded_allow_ips = ""
    secure_scheme_headers = {}
    forwarder_headers = ""
limit_request_line = 4094
limit_request_fields = 64
limit_request_field_size = 8190

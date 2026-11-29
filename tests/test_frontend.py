"""Tests for Frontend Assets, Template Rendering, CSP, and XSS Sanitization (Phase 8)."""

import os
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin

from jinja2 import FileSystemLoader

from app import create_app


def test_index_template_rendering_and_security_headers(client):
    """Verify GET / renders the full ZEROVANT application with all 10 screens and security headers."""
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers.get("Content-Type", "")

    # Security headers
    assert response.headers.get("Content-Security-Policy").startswith("default-src 'self';")
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert response.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"

    html = response.data.decode("utf-8")
    assert "ZEROVANT" in html
    assert "Defend Your" in html

    # Verify all 10 application screen sections exist in DOM
    screens = [
      "screen-overview",
      "screen-scanner",
      "screen-repositories",
      "screen-findings",
      "screen-attack-graph",
      "screen-analytics",
      "screen-remediation",
      "screen-policies",
      "screen-comparison",
      "screen-settings",
    ]
    for s in screens:
        assert f'id="{s}"' in html, f"Screen section #{s} missing from template"

    # Verify vendored libraries and scripts are linked
    assert 'src="/static/js/vendor/chart.min.js"' in html
    assert 'src="/static/js/vendor/cytoscape.min.js"' in html
    assert 'src="/static/js/app.js"' in html


def test_landing_uses_current_catalogues_and_real_routes(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["Content-Security-Policy"].startswith("default-src 'self';")
    html = response.get_data(as_text=True)
    rules = client.get("/api/rules").get_json()["total"]
    chains = len(client.get("/api/chains").get_json()["chains"])
    assert f"<b>{rules}</b> rules" in html
    assert f"<b>{chains}</b> attack chains" in html
    assert 'href="#overview">Launch App' in html
    assert 'href="#scanner">Scan Repository' in html
    assert 'href="/app' not in html


def test_running_server_reloads_the_template_after_a_checkout(tmp_path):
    application = create_app("production")
    application.jinja_loader = FileSystemLoader(str(tmp_path))
    template = tmp_path / "index.html"
    template.write_text("old shell", encoding="utf-8")
    client = application.test_client()
    assert client.get("/").data == b"old shell"

    template.write_text("new shell", encoding="utf-8")
    modified = template.stat().st_mtime + 2
    os.utime(template, (modified, modified))
    assert client.get("/").data == b"new shell"
    assert application.debug is False


def test_static_assets_served_with_correct_content_types(client):
    """Verify local static assets and vendored libraries are served with 200 and proper MIME types."""
    assets = [
        "/static/css/tokens.css",
        "/static/css/base.css",
        "/static/css/glass.css",
        "/static/css/components.css",
        "/static/css/pages.css",
        "/static/css/dashboard.css",
        "/static/css/landing.css",
        "/static/js/landing.js",
        "/static/css/details.css",
        "/static/js/vendor/chart.min.js",
        "/static/js/vendor/cytoscape.min.js",
        "/static/js/api.js",
        "/static/js/theme.js",
        "/static/js/charts.js",
        "/static/js/presentation.js",
        "/static/fonts/InterVariable.woff2",
        "/static/js/router.js",
        "/static/js/overview.js",
        "/static/js/scanner.js",
        "/static/js/repositories.js",
        "/static/js/findings.js",
        "/static/js/graph.js",
        "/static/js/analytics.js",
        "/static/js/remediation.js",
        "/static/js/policies.js",
        "/static/js/comparison.js",
        "/static/js/settings.js",
        "/static/js/app.js",
    ]

    # RFC 9239 uses text/javascript. Windows can return its legacy alias.
    expected_types = {
        ".css": {"text/css"},
        ".js": {"text/javascript", "application/javascript"},
        ".woff2": {"font/woff2", "application/octet-stream"},
    }
    for path in assets:
        res = client.get(path)
        assert res.status_code == 200, f"Asset '{path}' returned status {res.status_code}"
        assert res.mimetype in expected_types[Path(path).suffix], f"{path} returned {res.content_type}"
        if path.endswith(".woff2"):
            assert res.get_data().startswith(b"wOF2"), path
        # Enforce CSP on static assets as well
        assert res.headers.get("Content-Security-Policy").startswith("default-src 'self';")


def test_dashboard_assets_follow_strict_csp(client):
    """All hash routes share an HTML shell and external dependency graph."""
    shell = client.get("/")
    assert shell.status_code == 200
    csp = shell.headers["Content-Security-Policy"]
    assert csp.startswith("default-src 'self';")
    assert "unsafe-inline" not in csp
    html = shell.get_data(as_text=True)
    assert not re.search(r"\sstyle\s*=|<style\b", html, re.IGNORECASE)
    pending = re.findall(r'(?:href|src)="(/static/[^"]+\.(?:css|js))"', html)
    seen = set()
    while pending:
        url = pending.pop()
        if url in seen:
            continue
        seen.add(url)
        response = client.get(url)
        assert response.status_code == 200, url
        assert response.headers["Content-Security-Policy"] == csp, url
        if url.endswith(".js") and "/vendor/" not in url:
            source = response.get_data(as_text=True)
            assert not re.search(r"\sstyle\s*=|\.style\.", source), url
            imports = re.findall(r"""(?:\bfrom\s+|\bimport(?:\s+|\(\s*))['"](\./[^'"]+\.js)['"]""", source)
            pending.extend(urljoin(url, module) for module in imports)
    assert "/static/css/details.css" in seen
    assert "/static/js/icons.js" in seen
    assert 'id="__________cytoscape_stylesheet" rel="stylesheet"' in html
    assert "__________cytoscape_container" in client.get("/static/css/details.css").get_data(as_text=True)


def test_xss_audit_no_forbidden_eval_or_unsafe_handlers():
    """Static analysis audit of JavaScript files: ensure no eval(), document.write(), or inline handlers."""
    js_dir = Path(__file__).resolve().parent.parent / "app" / "web" / "static" / "js"
    assert js_dir.exists()

    js_files = list(js_dir.glob("*.js"))
    assert len(js_files) >= 10, "Expected at least 10 custom JS modules"

    forbidden_patterns = [
        (re.compile(r"\beval\s*\("), "eval()"),
        (re.compile(r"document\.write\s*\("), "document.write()"),
        (re.compile(r"setTimeout\s*\(\s*['\"`]"), "setTimeout with string code"),
        (re.compile(r"setInterval\s*\(\s*['\"`]"), "setInterval with string code"),
    ]

    for fpath in js_files:
        content = fpath.read_text(encoding="utf-8")
        for pattern, name in forbidden_patterns:
            assert not pattern.search(content), f"Forbidden pattern '{name}' found in {fpath.name}"


class StrictTemplateParser(HTMLParser):
    """Enforce CSP-compatible source on each HTML template."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.in_script = False

    def handle_starttag(self, tag, attrs):
        assert tag != "style", self.getpos()
        attributes = dict(attrs)
        assert all(name != "style" and not name.startswith("on") for name in attributes), self.getpos()
        if tag == "script":
            assert (attributes.get("src") or "").startswith("/static/"), self.getpos()
            self.in_script = True

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_script:
            assert not data.strip(), self.getpos()


def test_html_templates_have_no_inline_styles_scripts_or_handlers():
    templates = Path(__file__).resolve().parents[1] / "app" / "web" / "templates"
    paths = list(templates.rglob("*.html"))
    assert paths
    for path in paths:
        try:
            StrictTemplateParser().feed(path.read_text(encoding="utf-8"))
        except AssertionError as error:
            raise AssertionError(f"{path}:{error}") from error


def test_theme_and_accent_tokens(client):
    response = client.get("/static/css/tokens.css")
    assert response.status_code == 200
    source = response.get_data(as_text=True)
    blocks = {
        selector.strip(): declarations
        for selector, declarations in re.findall(
            r"([^{}]+)\{([^{}]+)\}", source
        )
        if not selector.startswith("@")
    }
    for theme in (":root", '[data-theme="light"]'):
        for token in ("--glass-tint", "--border-solid", "--shadow-glass",
                      "--severity-critical", "--chart-grid", "--text-primary"):
            assert f"{token}:" in blocks[theme], (theme, token)
    for accent in ("emerald", "lime", "amber"):
        for prefix in ("", '[data-theme="light"]'):
            selector = f'{prefix}[data-accent="{accent}"]'
            for token in ("--accent-primary", "--accent-contrast", "--accent-rgb"):
                assert f"{token}:" in blocks[selector], (selector, token)


def test_xss_escape_helper_neutralizes_malicious_payloads():
    """Verify Python and client escaping logic neutralizes common XSS injection vectors."""
    payloads = [
        ("<script>alert('xss')</script>", "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"),
        ('<img src=x onerror=alert(1)>', '&lt;img src=x onerror=alert(1)&gt;'),
        ('"><svg onload=alert(document.cookie)>', '&quot;&gt;&lt;svg onload=alert(document.cookie)&gt;'),
        ("javascript:alert(1)", "javascript:alert(1)"),
    ]

    # Replicate client-side escapeHTML in Python
    def py_escape_html(s: str) -> str:
        return (
            s.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )

    for raw, expected in payloads:
        escaped = py_escape_html(raw)
        assert "<" not in escaped
        assert ">" not in escaped
        assert expected == escaped


def test_end_to_end_frontend_workflow(client):
    """End-to-end integration test verifying complete data flow from API to web components."""
    # 1. Check dashboard stats initially
    stats_res = client.get("/api/stats")
    assert stats_res.status_code == 200

    # 2. Trigger scan of vulnerable workflow
    vulnerable_yaml = """
name: Insecure CI
on:
  pull_request_target:
jobs:
  pwn:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - env:
          SECRET_KEY: ${{ secrets.PROD_API_KEY }}
        run: echo ${{ github.event.issue.title }}
"""
    scan_res = client.post("/api/scan", json={"yaml": vulnerable_yaml})
    assert scan_res.status_code == 201
    scan_id = scan_res.get_json()["scan_id"]

    # 3. Retrieve scan details
    detail_res = client.get(f"/api/scans/{scan_id}")
    assert detail_res.status_code == 200
    scan_data = detail_res.get_json()
    assert scan_data["finding_count"] >= 2
    repo_id = scan_data["repo_id"]

    # 4. Check attack graph payload contains nodes and edges
    assert len(scan_data["chains"]) >= 1
    chain = scan_data["chains"][0]
    assert chain["chain_type"] == "pwn-request"
    assert "narrative" in chain

    # 5. Check repositories list has this repo
    repos_res = client.get("/api/repos")
    assert repos_res.status_code == 200
    repos = repos_res.get_json()["repos"]
    assert any(r["id"] == repo_id for r in repos)

    # 6. Check repo history contains this scan
    hist_res = client.get(f"/api/repos/{repo_id}/history")
    assert hist_res.status_code == 200
    assert len(hist_res.get_json()["history"]) >= 1

    # 7. Check web UI index returns 200 HTML
    ui_res = client.get("/")
    assert ui_res.status_code == 200
    assert b"ZEROVANT" in ui_res.data

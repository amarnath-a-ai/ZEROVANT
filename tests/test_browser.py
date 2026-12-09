"""Chromium checks for the real dashboard and its Flask API."""

import re
from pathlib import Path
from threading import Thread

import pytest
from werkzeug.serving import make_server

from app import create_app
from app.api import routes
from app.ingest import GitHubClient
from app.pipeline import run_scan

playwright = pytest.importorskip("playwright.sync_api")
expect = playwright.expect
FIXTURES = Path(__file__).parent / "fixtures"
ROUTES = (
    "landing", "overview", "scanner", "repositories", "findings", "attack-graph",
    "analytics", "remediation", "policies", "comparison", "settings",
)
CLEAN = """name: Check
on: push
permissions: read-all
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo checked
"""


@pytest.fixture
def hosted_tls_server(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    monkeypatch.delenv("ZEROVANT_HOSTED_AUTH", raising=False)
    for provider in ("GITHUB", "GOOGLE"):
        for setting in ("URL", "KEY"):
            monkeypatch.delenv(f"ZEROVANT_SUPABASE_{provider}_{setting}", raising=False)
    server = make_server("127.0.0.1", 0, None, ssl_context="adhoc")
    origin = f"https://127.0.0.1:{server.server_port}"
    server.app = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "HOSTED_STORAGE": "sqlite", "HOSTED_DATABASE_URL": "",
        "PUBLIC_ORIGIN": origin, "HOSTED_DATA_DIR": str(tmp_path / "browser-guest"),
    })
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield origin, server.app
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_guest_scan_cannot_submit_before_module_loads(chromium, hosted_tls_server):
    origin, _ = hosted_tls_server
    context = chromium.new_context(ignore_https_errors=True)
    try:
        page = context.new_page()
        page.route("**/static/js/guest.js", lambda route: route.abort())
        page.goto(origin + "/guest")
        page.get_by_label("GitHub Actions workflow YAML").fill(CLEAN)
        expect(page.get_by_role("button", name="Scan YAML")).to_be_disabled()
        expect(page.get_by_role("button", name="Scan repository")).to_be_disabled()
    finally:
        context.close()


def test_hosted_guest_scan_and_protected_dashboard(chromium, hosted_tls_server):
    origin, _ = hosted_tls_server
    context = chromium.new_context(ignore_https_errors=True)
    try:
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        response = page.goto(origin)
        assert response.headers["content-security-policy"].startswith("default-src 'self'")
        expect(page.get_by_role("heading", name=re.compile("Defend Your"))).to_be_visible()
        page.get_by_role("link", name="Sign Up").click()
        expect(page.get_by_role("heading", name="Create your ZEROVANT workspace")).to_be_visible()
        expect(page.get_by_text("Google sign-in is unavailable")).to_be_visible()
        page.get_by_role("link", name="Sign In", exact=True).click()
        expect(page.get_by_role("heading", name="Sign in to ZEROVANT")).to_be_visible()
        assert page.get_by_role("button", name="Continue with GitHub").count() == 0
        assert page.get_by_role("button", name="Continue with Google").count() == 0
        page.get_by_role("link", name="Continue as Guest").click()
        expect(page.locator("#guest-empty")).to_contain_text("Run a scan")
        yaml = (FIXTURES / "extension/vulnerable/ext_r29_missing_timeout.yml").read_text(encoding="utf-8")
        page.get_by_label("GitHub Actions workflow YAML").fill(yaml)
        page.get_by_role("button", name="Scan YAML").click()
        expect(page.get_by_role("heading", name=re.compile(r"^Risk score "))).to_be_visible()
        expect(page.get_by_role("list", name="Severity distribution")).to_contain_text("LOW 1")
        expect(page.locator(".guest-overview")).to_contain_text("1 workflow files scanned")
        page.get_by_label("Severity", exact=True).select_option("CRITICAL")
        expect(page.get_by_text("No findings match these filters.")).to_be_visible()
        page.get_by_label("Severity", exact=True).select_option("")
        finding = page.locator("#guest-results summary").first
        finding.click()
        expect(page.locator("#guest-results details[open] p").last).to_be_visible()
        assert context.request.get(origin + "/api/repos").status == 401
        assert errors == []
    finally:
        context.close()


def test_guest_repository_source_report_and_remediation(chromium, hosted_tls_server, monkeypatch):
    origin, _ = hosted_tls_server
    sha = "a" * 40
    monkeypatch.setattr(GitHubClient, "fetch_commit", lambda *args: sha)

    def fetch(self, url, name, ref):
        assert ref == sha and name == "ci.yml"
        return ".github/workflows/ci.yml", CLEAN.replace("    timeout-minutes: 5\n", "")

    monkeypatch.setattr(GitHubClient, "fetch_selected_workflow", fetch)
    context = chromium.new_context(ignore_https_errors=True, permissions=["clipboard-read", "clipboard-write"])
    try:
        page = context.new_page()
        from urllib.parse import quote

        target = "https://github.com/example/project/tree/" + sha
        submissions = []
        page.on("request", lambda request: submissions.append(request.method) if "/api/guest/scan" in request.url else None)
        page.goto(origin + "/guest#repo=" + quote(target, safe="") + "&workflow=ci.yml")
        expect(page.get_by_label("Public GitHub repository URL")).to_have_value(target)
        expect(page.get_by_label("Workflow filename (optional)")).to_have_value("ci.yml")
        expect(page.locator("#guest-status")).to_contain_text("Review the public repository URL")
        assert submissions == []
        page.get_by_role("button", name="Scan repository").click()
        expect(page.get_by_text("Analysis limited to ci.yml.")).to_be_visible()
        expect(page.get_by_role("link", name="Scanned commit " + sha[:12])).to_have_attribute(
            "href", f"https://github.com/example/project/commit/{sha}")
        page.locator("#guest-results summary").first.click()
        expect(page.get_by_role("link", name="View workflow line on GitHub")).to_have_attribute(
            "href", re.compile(rf"https://github.com/example/project/blob/{sha}/\.github/workflows/ci\.yml#L[1-9]"))
        page.get_by_role("button", name="Copy suggested diff").click()
        expect(page.locator("#guest-status")).to_contain_text("Suggested diff copied")
        assert "timeout-minutes" in page.evaluate("navigator.clipboard.readText()")
        with page.expect_download() as download:
            page.get_by_role("button", name="Download JSON report").click()
        assert download.value.suggested_filename == "zerovant-scan.json"
        assert sha in download.value.path().read_text(encoding="utf-8")
    finally:
        context.close()


def test_provider_navigation_keeps_self_only_form_policy(chromium, hosted_tls_server):
    pytest.importorskip("jwt")
    from app.integrations.supabase_auth import SupabaseProvider

    origin, app = hosted_tls_server
    project = "https://" + "a" * 20 + ".supabase.co"
    app.extensions["hosted_providers"] = {
        "github": SupabaseProvider("github", project, "test-only-browser-key"),
    }

    class FlowStore:
        def start(self, provider, link_session):
            assert provider == "github" and link_session is None
            return "s" * 43, "v" * 64

    app.extensions["hosted_identity"] = FlowStore()
    context = chromium.new_context(ignore_https_errors=True)
    try:
        page = context.new_page()
        errors = []
        page.on("console", lambda event: errors.append(event.text) if event.type == "error" else None)
        page.route(project + "/**", lambda route: route.fulfill(status=200, body="Controlled provider"))
        response = page.goto(origin + "/login")
        assert "form-action 'self'" in response.headers["content-security-policy"]
        page.get_by_role("button", name="Continue with GitHub").click()
        expect(page.get_by_text("Controlled provider")).to_be_visible()
        assert page.url.startswith(project + "/auth/v1/authorize?")
        assert "code_challenge_method=s256" in page.url
        assert not errors
    finally:
        context.close()


def test_github_connections_is_visible_only_when_configured(chromium, hosted_tls_server):
    from types import SimpleNamespace

    from app.api.limiter import InMemoryRateLimiter
    from app.web.github_app import github_app

    origin, app = hosted_tls_server
    app.extensions["hosted_accounts"].add("browser-member", "test-only browser login")
    app.extensions["github_app"] = SimpleNamespace(install_url="https://github.com/apps/test-only/installations/new")
    app.extensions["github_app_store"] = SimpleNamespace(
        installations=lambda _: [{"id": 51, "login": "example", "kind": "User", "active": True}],
        repositories=lambda _: [{"id": 77, "url": "https://github.com/example/private", "private": True}],
        can_manage=lambda _: True,
    )
    app.extensions["github_app_limiter"] = InMemoryRateLimiter()
    app.register_blueprint(github_app)
    context = chromium.new_context(ignore_https_errors=True)
    try:
        page = context.new_page()
        page.goto(origin + "/login")
        page.get_by_label("Username").fill("browser-member")
        page.get_by_label("Password").fill("test-only browser login")
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.get_by_role("link", name="Connect GitHub").click()
        expect(page.get_by_role("heading", name="GitHub connections")).to_be_visible()
        expect(page.get_by_text("Private · Connected", exact=False)).to_be_visible()
        expect(page.get_by_role("button", name="Revoke workspace access")).to_be_visible()

        state = {
            "id": "a" * 32, "repository": "example/private", "enabled": True, "interval_hours": 6,
            "last_status": "quota_exhausted", "next_check": 1796000000, "last_success": 1795913600,
            "commit_sha": "b" * 40, "risk_score": 20, "prior_risk_score": 18,
            "changes": {"introduced": 2, "resolved": 1, "persistent": 1, "recurring": 1},
            "activity": [{"commit_sha": "b" * 40, "status": "queued", "reason": "rate_limited",
                          "received_at": 1795900000, "next_attempt": 1796000000, "attempts": 1}],
        }
        submissions = []

        def monitor_requests(route):
            if route.request.method == "POST":
                submissions.append(route.request.post_data_json)
                return route.fulfill(status=201, json={"id": state["id"]})
            return route.fulfill(json={"monitors": [state]})

        page.route(origin + "/api/monitors", monitor_requests)
        page.goto(origin + "/workspace#monitoring")
        expect(page.get_by_text("Automatic checks require a running scheduler.", exact=False)).to_be_visible()
        page.get_by_label("Connected repository").select_option("77")
        page.get_by_role("button", name="Monitor connected repository").click()
        expect(page.get_by_text("Monitor added.")).to_be_visible()
        assert submissions == [{"github_repo_id": "77", "interval_hours": 6}]
        expect(page.get_by_text("Workspace scan quota reached", exact=False)).to_be_visible()
        expect(page.get_by_text("2 introduced · 1 resolved · 1 persistent · 1 recurring")).to_be_visible()
        page.get_by_text("Recent push activity").click()
        expect(page.get_by_text("GitHub rate limit reached", exact=False)).to_be_visible()
        state.update(last_status="revoked", enabled=False, activity=[], changes=None, risk_score=None)
        page.get_by_role("button", name="Refresh list").click()
        expect(page.get_by_text("Repository access revoked", exact=False)).to_be_visible()
        expect(page.get_by_role("button", name="Remove monitor")).to_be_visible()
    finally:
        context.close()


def test_remediation_preview_and_local_approval_in_chromium(chromium, hosted_tls_server):
    from types import SimpleNamespace

    origin, app = hosted_tls_server
    app.extensions["hosted_accounts"].add("remediation-member", "test-only browser login")
    app.extensions["remediation_store"] = SimpleNamespace(pending=lambda _: [])
    context = chromium.new_context(ignore_https_errors=True)
    scan = {
        "id": "scan-controlled-remediation",
        "repo_name": "github-app:27",
        "findings": [{
            "id": "f-01", "rule_id": "missing-timeout", "title": "Missing timeout", "severity": "LOW",
            "explanation": {"fix_diff": "@@\n+timeout-minutes: 15", "source": "template"},
        }],
    }
    calls = []

    def preview_request(route):
        calls.append(route.request.post_data_json)
        return route.fulfill(json={
            "id": "a" * 64, "can_approve": True, "before_risk": 18, "after_risk": 0,
            "resolved_count": 1, "new_count": 0, "warning": "Review long-running jobs.",
            "patch": "+timeout-minutes: 15\n", "remote_write": False,
        })

    def approve_request(route):
        calls.append(route.request.post_data_json)
        return route.fulfill(json={"status": "approved_locally", "remote_write": False})

    try:
        page = context.new_page()
        page.goto(origin + "/login")
        page.get_by_label("Username").fill("remediation-member")
        page.get_by_label("Password").fill("test-only browser login")
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.route(origin + "/api/scans/" + scan["id"], lambda route: route.fulfill(json=scan))
        page.route(origin + "/api/remediation/preview", preview_request)
        page.route(origin + "/api/remediation/" + "a" * 64 + "/approve", approve_request)
        page.goto(origin + "/workspace#remediation?scan_id=" + scan["id"])
        page.get_by_role("button", name="Validate at scanned commit").click()
        expect(page.get_by_text("Static validation passed.", exact=False)).to_be_visible()
        expect(page.get_by_label("Validated before and after patch")).to_contain_text("timeout-minutes")
        page.get_by_role("button", name="Approve local PR plan").click()
        expect(page.get_by_text("Plan approved locally.", exact=False)).to_be_visible()
        assert calls == [{"scan_id": scan["id"], "finding_id": "f-01"}, {"confirmed": True}]
    finally:
        context.close()


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(GitHubClient, "fetch_workflows", lambda *_a, **_kw: [("check.yml", CLEAN)])
    fixtures = [
        FIXTURES / "vulnerable" / "chain_pwn_request.yml",
        FIXTURES / "extension" / "chains" / "chain_oidc_abuse.yml",
    ]
    local = tmp_path / "workflow"
    local.mkdir()
    (local / "check.yml").write_text(CLEAN, encoding="utf-8")
    database = tmp_path / "browser.db"
    first = run_scan(fixtures[0], repo_name="Browser demo", repo_url="local://browser-demo", db_path=database)
    run_scan(CLEAN, "pasted_yaml", "Browser demo", "local://browser-demo", db_path=database)
    alternate = tmp_path / "multiple-chains"
    alternate.mkdir()
    for path in fixtures:
        (alternate / path.name).write_bytes(path.read_bytes())
    second = run_scan(alternate, repo_name="Other demo", repo_url="local://other-demo", db_path=database)
    application = create_app(test_config={
        "DATABASE_PATH": str(database),
        "ALLOW_LOCAL_PATH": True,
        "LOCAL_SCAN_ROOT": str(tmp_path),
    })
    http = make_server("127.0.0.1", 0, application, threaded=True)
    thread = Thread(target=http.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{http.server_port}", first, second
    finally:
        http.shutdown()
        thread.join()
        http.server_close()


@pytest.fixture(scope="module")
def chromium():
    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch()
        yield browser
        browser.close()


@pytest.fixture
def tab(chromium):
    context = chromium.new_context(
        color_scheme="dark",
        viewport={"width": 1440, "height": 900},
        permissions=["clipboard-read", "clipboard-write"],
    )
    page = context.new_page()
    page.set_default_timeout(6000)
    try:
        yield page
    finally:
        context.close()


def open_screen(page, origin, route, scan=None):
    suffix = f"?scan_id={scan}" if scan else ""
    page.goto(f"{origin}/#{route}{suffix}")
    screen = "#view-landing" if route == "landing" else f"#screen-{route}"
    expect(page.locator(screen)).to_be_visible()


def copy_contents(page):
    return page.evaluate("navigator.clipboard.readText()").replace("\r\n", "\n")


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_every_screen_has_clean_console_and_csp(server, tab, theme):
    origin, scan, _ = server
    tab.emulate_media(color_scheme=theme)
    tab.add_init_script("""
      window.cspViolations = [];
      document.addEventListener('securitypolicyviolation', (event) => {
        window.cspViolations.push(event.effectiveDirective + ': ' + event.blockedURI);
      });
    """)
    errors = []
    tab.on("pageerror", lambda error: errors.append(str(error)))
    tab.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    tab.on("requestfailed", lambda request: errors.append(f"{request.method} {request.url} {request.failure}"))
    for route in ROUTES:
        route_scan = scan if route in {"findings", "attack-graph", "remediation"} else None
        suffix = f"?scan_id={route_scan}" if route_scan else ""
        response = tab.goto(f"{origin}/?screen={route}#{route}{suffix}", wait_until="networkidle")
        assert response.status == 200
        assert response.headers["content-security-policy"].startswith("default-src 'self';")
        expect(tab.locator("#view-landing" if route == "landing" else f"#screen-{route}")).to_be_visible()
        assert tab.evaluate("window.cspViolations") == [], route
        assert errors == [], (route, errors)


def test_launch_sidebar_search_and_saved_theme(server, tab):
    origin, _, _ = server
    tab.goto(origin)
    landing = tab.locator("#view-landing")
    landing.get_by_role("button", name="Switch to light theme").press("Space")
    expect(tab.locator("html")).to_have_attribute("data-theme", "light")
    landing.get_by_role("link", name="Launch App").click()
    expect(tab.locator("#screen-overview")).to_be_visible()
    expect(tab.locator("html")).to_have_attribute("data-theme", "light")
    sidebar = tab.locator("#workspace-navigation")
    for route in ROUTES[1:]:
        sidebar.locator(f'[data-route="{route}"]').click()
        expect(tab.locator(f"#screen-{route}")).to_be_visible()
        expect(sidebar.locator(f'[data-route="{route}"]')).to_have_attribute("aria-current", "page")
    tab.locator(".app-topbar").get_by_role("link", name="New Scan").click()
    expect(tab.locator("#screen-scanner")).to_be_visible()
    toggle = tab.locator(".app-topbar .theme-toggle-btn")
    toggle.click()
    expect(tab.locator("html")).to_have_attribute("data-theme", "dark")
    toggle.click()
    search = tab.locator("#global-search-input")
    search.fill("R001")
    search.press("Enter")
    expect(tab.locator("#findings-search-input")).to_have_value("R001")
    tab.reload()
    expect(tab.locator("html")).to_have_attribute("data-theme", "light")


def test_unavailable_screen_module_does_not_interrupt_navigation(server, tab):
    origin, _, _ = server
    tab.route("**/static/js/scanner.js", lambda route: route.abort())
    tab.goto(origin)
    tab.locator("#view-landing").get_by_role("link", name="Launch App").click()
    expect(tab.locator("#screen-overview")).to_be_visible()
    tab.locator('.app-sidebar [data-route="scanner"]').click()
    expect(tab.get_by_text("This page could not load. Reload and try again.")).to_be_visible()
    tab.locator('.app-sidebar [data-route="policies"]').click()
    expect(tab.locator("#policies-catalog-list tr").first).to_be_visible()


def test_scan_source_tabs_and_submission(server, tab):
    origin, _, _ = server
    sample = (FIXTURES / "vulnerable" / "chain_pwn_request.yml").read_text(encoding="utf-8")
    open_screen(tab, origin, "scanner")
    screen = tab.locator("#screen-scanner")
    assert screen.locator("[data-source]").all_text_contents() == ["GitHub URL", "Pasted YAML", "Local directory"]
    inputs = [
        ("Pasted YAML", "#scan-yaml", sample),
        ("Local directory", "#scan-local-path", "workflow"),
        ("GitHub URL", "#scan-repo-url", "https://github.com/example/project"),
    ]
    for label, selector, value in inputs:
        tab.locator('.app-sidebar [data-route="scanner"]').click()
        screen.get_by_role("button", name=label, exact=True).click()
        expect(screen.get_by_role("button", name=label, exact=True)).to_have_attribute("aria-pressed", "true")
        tab.locator(selector).fill(value)
        with tab.expect_response(f"{origin}/api/scan") as submission:
            screen.get_by_role("button", name="Start Scan").click()
        assert submission.value.status == 201
        expect(tab.locator("#screen-findings")).to_be_visible()
        if label == "Pasted YAML":
            expect(tab.locator(".finding-row").first).to_be_visible()
    tab.locator('.app-sidebar [data-route="repositories"]').click()
    tab.get_by_role("button", name="Audit Now").click()
    expect(tab.locator("#scan-repo-url")).to_have_value("https://github.com/example/project")


def test_findings_filters_sort_and_expand(server, tab):
    origin, scan, _ = server
    open_screen(tab, origin, "findings", scan)
    rows = tab.locator(".finding-row")
    expect(rows.first).to_be_visible()
    total = rows.count()
    source_findings = tab.request.get(f"{origin}/api/scans/{scan}").json()["findings"]
    for severity in ("critical", "high", "medium", "low", "info"):
        tab.locator(f'[data-severity="{severity}"]').click()
        expect(rows).to_have_count(sum(item["severity"].lower() == severity for item in source_findings))
    tab.locator('[data-severity="all"]').click()
    expect(rows).to_have_count(total)
    tab.locator("#findings-sort").select_option("location")
    first_position = rows.first.locator("td").nth(3).inner_text()
    assert first_position.endswith(":7")
    tab.locator("#findings-sort").select_option("severity")
    expect(rows.first.locator("td").nth(2)).to_have_text("Critical")
    tab.locator("#findings-sort").select_option("score")
    assert rows.first.locator("td").nth(4).inner_text() == "10"
    tab.locator("#findings-category").select_option("Privilege Escalation")
    expect(rows).to_have_count(1)
    tab.locator("#findings-category").select_option("")
    tab.locator("#findings-tier").select_option("core")
    tab.locator("#findings-search-input").fill("R003")
    expect(rows).to_have_count(1)
    button = rows.first.get_by_role("button")
    button.press("Enter")
    expect(button).to_have_attribute("aria-expanded", "true")
    detail = tab.locator(".finding-detail-row:visible")
    expect(detail.get_by_role("heading", name="Why")).to_be_visible()
    detail.get_by_role("button", name="Copy diff").click()
    expect(tab.get_by_text("Diff copied.")).to_be_visible()
    assert copy_contents(tab).startswith("--- ")
    button.click()
    expect(detail).to_have_count(0)
    button.click()
    detail.get_by_role("link", name="Open in Remediation Centre").click()
    expect(tab.locator("#remediation-title")).to_contain_text("PR Head Checkout")


def test_graph_switch_node_and_fit(server, tab):
    origin, scan, multiple = server
    open_screen(tab, origin, "attack-graph", scan)
    canvas = tab.locator("#cy")
    expect(canvas).to_be_visible()
    tab.get_by_role("button", name="List", exact=True).click()
    expect(tab.locator("#graph-chain-list")).to_contain_text("pwn-request")
    tab.get_by_role("button", name="Graph", exact=True).click()
    tab.get_by_role("button", name="Fit graph").click()
    point = canvas.evaluate("(el) => { const p = el._cyreg.cy.nodes()[0].renderedPosition(); return {x: p.x, y: p.y}; }")
    canvas.click(position=point)
    expect(tab.locator("#graph-node-detail")).to_contain_text("pull_request_target")
    position = canvas.evaluate("(el) => { const p = el._cyreg.cy.nodes().find((node) => node.data('finding_id')).renderedPosition(); return {x: p.x, y: p.y}; }")
    canvas.click(position=position)
    tab.get_by_role("link", name="Go to finding").click()
    expect(tab.locator(".finding-detail-row:visible")).to_be_visible()
    open_screen(tab, origin, "attack-graph", multiple)
    paths = tab.locator("#graph-path-choices button")
    expect(paths.nth(1)).to_be_visible()
    paths.nth(1).click()
    expect(paths.nth(1)).to_have_attribute("aria-pressed", "true")
    tab.locator(".graph-statistics summary").click()
    expect(tab.locator(".graph-statistics")).not_to_have_attribute("open", "")
    tab.set_viewport_size({"width": 390, "height": 844})
    tab.locator("#chain-select").select_option(index=0)
    expect(tab.locator("#cy")).to_be_visible()


def test_remediation_copy_fix_and_copy_diff(server, tab):
    origin, scan, _ = server
    open_screen(tab, origin, "remediation", scan)
    select = tab.locator("#remediation-select")
    expect(select).to_be_enabled()
    tab.locator("#remediation-queue").get_by_role("button", name="R003", exact=False).click()
    tab.locator("#remediation-why-tab").click()
    expect(tab.locator("#remediation-fix-view")).to_be_hidden()
    expect(tab.locator("#remediation-explanation")).to_contain_text("Why it matters")
    tab.locator("#remediation-fix-tab").click()
    expect(tab.locator("#remediation-fix-view")).to_be_visible()
    tab.locator("#btn-copy-fix").click()
    expect(tab.get_by_text("Suggested fix copied.")).to_be_visible()
    assert copy_contents(tab).lstrip().startswith("on: pull_request #")
    tab.locator("#btn-copy-diff").click()
    expect(tab.get_by_text("Diff copied.")).to_be_visible()
    assert copy_contents(tab).startswith("--- ")
    tab.locator("#remediation-raw summary").click()
    expect(tab.locator("#remediation-raw-patch")).to_be_visible()


def test_history_comparison_and_rule_catalogue(server, tab):
    origin, _, _ = server
    open_screen(tab, origin, "repositories")
    row = tab.get_by_role("row", name="Browser demo", exact=False)
    row.get_by_role("link", name="History").click()
    expect(tab.locator("#history-tbody tr")).to_have_count(2)
    baseline = tab.locator("#compare-scan-a-select")
    target = tab.locator("#compare-scan-b-select")
    expect(baseline).to_be_enabled()
    old = baseline.input_value()
    new = target.input_value()
    button = tab.locator("#btn-run-comparison")
    with tab.expect_response(lambda response: "/compare?" in response.url and response.ok):
        button.click()
    expect(tab.locator("#comparison-results-container")).to_contain_text("Successfully Remediated")
    target.select_option(old)
    button.click()
    expect(tab.get_by_text("Choose two different scans to compare.")).to_be_visible()
    baseline.select_option(new)
    with tab.expect_response(lambda response: "/compare?" in response.url and response.ok):
        button.click()
    expect(tab.locator("#comparison-results-container")).to_contain_text("Newly Introduced")
    repository = tab.locator("#compare-repo-select")
    current = repository.input_value()
    other = repository.locator("option").filter(has_text="Other demo").get_attribute("value")
    repository.select_option(value=other)
    expect(tab.locator("#history-tbody tr")).to_have_count(1)
    expect(baseline).to_be_disabled()
    repository.select_option(value=current)
    expect(tab.locator("#history-tbody tr")).to_have_count(2)
    tab.locator("#history-tbody a").first.click()
    expect(tab.locator("#screen-findings")).to_be_visible()
    tab.locator('.app-sidebar [data-route="policies"]').click()
    expect(tab.locator("#policies-catalog-list tr").first).to_be_visible()
    tab.get_by_role("searchbox", name="Filter rules").fill("R003")
    expect(tab.locator("#policies-catalog-list tr")).to_have_count(1)


def test_settings_accents_and_mobile_menu(server, tab):
    origin, _, _ = server
    open_screen(tab, origin, "settings")
    for accent in ("lime", "amber", "emerald"):
        tab.locator(f'[data-accent-choice="{accent}"]').click()
        expect(tab.locator("html")).to_have_attribute("data-accent", accent)
    tab.get_by_role("button", name="Light", exact=True).click()
    for choice in ("lime", "amber"):
        tab.locator(f'[data-accent-choice="{choice}"]').click()
        panel = tab.locator(".settings-panel").first
        expect(panel).to_have_css("background-color", "rgb(251, 253, 252)")
    tab.get_by_role("button", name="System", exact=True).click()
    expect(tab.locator('[data-theme-choice="system"]')).to_have_attribute("aria-pressed", "true")
    expect(tab.locator("#github-connection-status")).to_have_text("Public GitHub API limits apply.")
    expect(tab.locator("#btn-save-github-token")).to_be_disabled()
    tab.set_viewport_size({"width": 390, "height": 844})
    menu = tab.locator("#btn-mobile-menu")
    menu.click()
    expect(menu).to_have_attribute("aria-expanded", "true")
    tab.keyboard.press("Escape")
    expect(menu).to_have_attribute("aria-expanded", "false")
    menu.click()
    tab.locator('.app-sidebar [data-route="overview"]').click()
    expect(menu).to_have_attribute("aria-expanded", "false")
    expect(tab.locator("#screen-overview")).to_be_visible()



@pytest.mark.parametrize("width", [1440, 820, 390])
def test_landing_navigation_and_responsive_layout(server, tab, width):
    origin, _, _ = server
    tab.set_viewport_size({"width": width, "height": 900})
    tab.emulate_media(reduced_motion="reduce")
    tab.goto(origin)
    landing = tab.locator("#view-landing")
    expect(landing).to_be_visible()
    expect(landing.locator(".slab")).to_be_visible()
    assert not tab.evaluate("document.documentElement.scrollWidth > window.innerWidth")
    landing.get_by_role("link", name="Explore Platform").click()
    expect(landing.locator("#platform")).to_be_focused()
    if width == 1440:
        nav = landing.get_by_role("navigation")
        for name, target in [("Platform", "platform"), ("Rules & Chains", "rules"), ("Risk Methodology", "risk")]:
            nav.get_by_role("link", name=name, exact=True).click()
            expect(landing.locator("#" + target)).to_be_focused()
        nav.get_by_role("link", name="Scanner", exact=True).click()
        expect(tab.locator("#screen-scanner")).to_be_visible()
        tab.goto(origin)
    landing.get_by_role("link", name="Scan Repository", exact=True).click()
    expect(tab.locator("#screen-scanner")).to_be_visible()



def test_overview_audit_link_and_github_connection(server, tab, monkeypatch):
    origin, _, _ = server
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setattr(routes, "verify_github_token", lambda: {"login": "browser-fixture", "type": "User"})
    open_screen(tab, origin, "overview")
    tab.locator("#overview-audits").get_by_role("link", name="View audit").first.click()
    expect(tab.locator("#screen-findings")).to_be_visible()
    open_screen(tab, origin, "overview")
    tab.locator("#screen-overview").get_by_role("link", name="Repositories").click()
    expect(tab.locator("#screen-repositories")).to_be_visible()
    open_screen(tab, origin, "settings")
    button = tab.get_by_role("button", name="Test Connection")
    expect(button).to_be_enabled()
    button.click()
    expect(tab.locator("#github-connection-status")).to_have_text("Connected as @browser-fixture (User).")

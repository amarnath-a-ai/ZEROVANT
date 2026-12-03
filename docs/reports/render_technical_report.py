"""Render the technical report with Markdown and Playwright installed locally."""

import re
from base64 import b64encode
from html import escape
from pathlib import Path

import markdown
from playwright.sync_api import sync_playwright

REPORT_NAME = "ZEROVANT_Technical_Development_Report"
REPORT_DIR = Path(__file__).resolve().parent
STYLES = """
@page { size: A4; margin: 18mm 17mm 20mm; }
* { box-sizing: border-box; }
body { margin: 0; color: #182a2b; font: 10.4pt/1.44 "Segoe UI", sans-serif; }
.cover { min-height: 247mm; padding: 55mm 13mm 10mm; border-left: 3mm solid #147461;
  break-after: page; background: #f0f8f5; }
.cover h1 { margin: 0; color: #14584a; font-size: 44pt; letter-spacing: .04em; }
.cover h2 { font-size: 22pt; border: 0; padding: 0; margin: 8mm 0 13mm; }
.cover p { font-size: 11pt; }
h2, h3 { color: #174f46; break-after: avoid; }
.report-main > h2 { border-bottom: 1px solid #abc9c2; padding-bottom: 2mm;
  margin: 7mm 0 3mm; font-size: 21pt; }
.report-main > h2:first-child { margin-top: 0; }
[id="1-project-overview"] { break-before: page; }
h3 { margin: 5mm 0 1.5mm; font-size: 13pt; }
p { margin: 1.3mm 0 3mm; widows: 3; orphans: 3; }
.report-main img { display: block; max-width: 100%; max-height: 116mm; margin: 2mm auto; }
.report-main p:has(> img) { break-inside: avoid; }
.report-main h4:has(+ p > img) { break-after: avoid; }
a { color: #14584a; text-decoration-color: #8fb8ad; }
#table-of-contents + ol { columns: 2; margin: 3mm 0 0; padding: 4mm 9mm;
  background: #ebf5f2; }
#table-of-contents + ol li { break-inside: avoid; }
li { padding-bottom: 1.1mm; orphans: 2; widows: 2; }
table { width: 100%; margin: 4mm 0; border-collapse: collapse; font-size: 9.25pt; }
thead { display: table-header-group; background: #174f46; color: #fff; }
th, td { padding: 1.7mm 2.4mm; text-align: left; vertical-align: top; overflow-wrap: anywhere;
  border-bottom: 1px solid #d8e6e2; }
tr { break-inside: avoid; }
tbody tr:nth-child(even) { background: #f0f6f4; }
code { font-family: Consolas, monospace; font-size: .9em; overflow-wrap: anywhere; }
pre { background: #eef5f4; border-left: 2px solid #428578; margin: 4mm 0; padding: 3mm 4mm;
  white-space: pre-wrap; overflow-wrap: anywhere; break-inside: avoid; }
.flow { margin: 3mm 0; padding: 2.2mm; background: #eef6f3; border: 1px solid #b4d0c8;
  border-radius: 2mm; break-inside: avoid; }
.flow-track { display: flex; align-items: stretch; gap: 2.4mm; padding: .8mm 0; }
.node { display: flex; align-items: center; justify-content: center; flex: 1; min-width: 0;
  border: 1px solid #87ad9f; border-radius: 1.2mm; padding: 1.8mm 1.1mm; text-align: center;
  font-size: 8pt; line-height: 1.17; font-weight: 600; background: #fff; overflow-wrap: anywhere; }
.arrow { flex: none; display: grid; place-items: center; color: #19644f; font-size: 13pt; }
"""
FOOTER = """
<div style="width:100%;padding:0 17mm;color:#48605d;font:8pt Arial;display:flex;
justify-content:space-between;">
<span>ZEROVANT · Technical development report</span>
<span><span class="pageNumber"></span> / <span class="totalPages"></span></span>
</div>
"""


def render_flow(match):
    tracks = []
    for line in match.group(1).strip().splitlines():
        nodes = [f'<span class="node">{escape(label.strip())}</span>' for label in line.split("→")]
        track = '<span class="arrow" aria-hidden="true">→</span>'.join(nodes)
        tracks.append(f'<div class="flow-track">{track}</div>')
    return '\n<div class="flow">\n' + "\n".join(tracks) + "\n</div>\n"


def main():
    source = (REPORT_DIR / f"{REPORT_NAME}.md").read_text(encoding="utf-8")
    cover, report = source.split("<!-- report-cover-end -->", maxsplit=1)
    cover_html = markdown.markdown(cover)
    report = re.sub(r"^\x60{3}flow\n(.*?)^\x60{3}$", render_flow, report, flags=re.MULTILINE | re.DOTALL)
    report_html = markdown.markdown(
        report, extensions=["fenced_code", "tables", "toc", "sane_lists"],
        extension_configs={"toc": {"toc_depth": "2-2"}},
    )

    def embed_screenshot(match):
        image = REPORT_DIR / "phase09-ui" / match.group(1)
        return 'src="data:image/jpeg;base64,' + b64encode(image.read_bytes()).decode("ascii") + '"'

    report_html = re.sub(r'src="phase09-ui/([a-z]+\.jpg)"', embed_screenshot, report_html)
    document = f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><title>ZEROVANT Technical Development Report</title>
<style>{STYLES}</style><body>
<section class="cover">{cover_html}</section><main class="report-main">{report_html}</main>
</body></html>"""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 665, "height": 1000})
        page.set_content(document)
        page.emulate_media(media="print")
        page.evaluate("document.fonts.ready")
        missing_links = page.locator('a[href^="#"]').evaluate_all(
            "links => links.filter(a => !document.getElementById(a.hash.slice(1))).map(a => a.hash)"
        )
        if missing_links:
            raise RuntimeError(f"Missing report anchors: {missing_links}")
        overflow = page.locator("table,pre,.flow,.node").evaluate_all(
            "elements => elements.filter(e => e.scrollWidth > e.clientWidth + 1).map(e => e.innerText)"
        )
        if overflow:
            raise RuntimeError(f"Report content overflows its print column: {overflow}")
        page.pdf(
            path=REPORT_DIR / f"{REPORT_NAME}.pdf", prefer_css_page_size=True,
            print_background=True, display_header_footer=True, header_template="<span></span>",
            footer_template=FOOTER, tagged=True, outline=True,
        )


if __name__ == "__main__":
    main()

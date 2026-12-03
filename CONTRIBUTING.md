# Contributing to ZEROVANT

Use Python 3.11 and an isolated checkout. Install test dependencies with `python -m pip install -r requirements-dev.txt`. Playwright browser cases need Chromium. PostgreSQL cases need disposable loopback databases as described in the integration tests.

Run `python -m pytest -q`, `python -m ruff check .`, `node --test tests/extension.test.mjs` and `git diff --check` as applicable. Use synthetic YAML and invented credentials. Never run scanned workflow content. Preserve stable rule identifiers, scoring behavior, redaction and API contracts. Document changes, measured test results and limitations.

Use the [security policy](SECURITY.md) for vulnerabilities. The project uses the [MIT license](LICENSE) with [third-party notices](THIRD_PARTY_NOTICES.md).

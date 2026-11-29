# Testing Strategy

Run the full suite and lint from the repository root.

```sh
python -m pytest --cov=app --cov=benchmark --cov=cli --cov-report=term
python -m ruff check
python cli.py scan .github/workflows --exit-code
```

Phase 10 measured **89% statement coverage** on Windows with Python 3.11.9, pytest 9.0.3 and pytest-cov 5.0.0. The full suite passed 280 tests with no skips. The coverage run instrumented the application, CLI and benchmark. The report counted 4,557 statements and 493 misses. The benchmark unit tests also work when optional comparison binaries are absent. Run the separate benchmark command with the published Zizmor version for measured external-tool results.

The hardening tests cover URL ambiguity and client policy, YAML resource limits, local paths, forwarded-header handling, logging, default Host policy, ReDoS regression input, SQLite permissions and model opt-in. Integration tests cover raw-body HMAC, replay handling, bounded upstream data and the self-audited CI workflow. Frontend checks cover response headers and repository URL validation. JavaScript execution and external service behavior are outside Python statement coverage.

## Chromium browser checks

Install the optional development requirements and Chromium with:

```powershell
python -m pip install -r requirements-dev.txt
python -m playwright install chromium
python -m pytest -q tests/test_browser.py
```

GitHub Actions installs Chromium with its Linux dependencies and runs these checks with pytest. A minimal installation without Playwright skips the browser module. Tests use a loopback Flask server and temporary database.

## Test Levels

1. **Unit Tests**:
   - `test_parser.py`: YAML parsing, line mapping, schema validation, AST node structure.
   - `test_rules.py`: Independent testing of all 10 rules against positive and negative fixtures.
   - `test_correlation.py`: Graph building and attack chain pattern matching.
   - `test_scoring.py`: Deterministic scoring formulas, multipliers, and edge cases.
   - `test_explainability.py`: Template rendering, unified diff accuracy, and LLM fallback safety.
   - `test_storage.py`: SQLite schema creation, CRUD operations, and cascade constraints.
   - `test_api.py`: Flask endpoints, request schema validation, and HTTP response codes.

2. **Integration Tests**:
   - `test_integration.py`: End-to-end flow from raw workflow ingestion to database storage and API rendering.

3. **Fixture Corpus Validation**:
   - `test_fixtures.py`: Integrity of all hand-written and real-world fixtures and ground truth validation.

4. **Benchmark Evaluation**:
   - Precision, recall, and F1-score evaluation against `benchmark/ground_truth.json`.


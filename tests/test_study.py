"""Tests for the study's anonymous cache and aggregate metrics."""

import hashlib
from unittest.mock import MagicMock

from study.analyse import aggregate_scope, cooccurrences, sample_findings
from study.collect_repos import API, Collector, store_workflow


def test_study_aggregation_counts_distinct_scopes():
    rows = [
        {"repository": "A", "workflow": "a1", "rule": "X"},
        {"repository": "A", "workflow": "a1", "rule": "X"},
        {"repository": "A", "workflow": "a2", "rule": "Y"},
        {"repository": "B", "workflow": "b1", "rule": "X"},
    ]
    assert aggregate_scope(rows, "rule", {"X", "Y", "Z"}, 2, 4) == [
        ("X", 2, 100.0, 2, 50.0), ("Y", 1, 50.0, 1, 25.0), ("Z", 0, 0.0, 0, 0.0),
    ]
    assert cooccurrences(rows) == [("X", "Y", 1)]


def test_study_sample_is_disjoint_stratified_and_seeded():
    rows = [{"id": f"F{i:03d}", "rule": "rare" if i == 19 else "common"} for i in range(20)]
    sample = sample_findings(rows, 8)
    assert len({row["id"] for row in sample}) == 8
    assert sample == sample_findings(list(reversed(rows)), 8)
    assert sum(row["rule"] == "rare" for row in sample) == 1


def test_study_cache_records_only_verified_credential_free_sources(tmp_path):
    path = tmp_path / "r001-w001.yml"
    ordinary = b"name: Test\n"
    literal = b"env:\n  API_KEY: " + b"a" * 30 + b"\n"
    reference = b"env:\n  API_KEY: $" b"{{ secrets.API_KEY }}\n"

    def sha(body):
        return hashlib.sha1(f"blob {len(body)}\0".encode() + body, usedforsecurity=False).hexdigest()

    assert store_workflow(path, literal, sha(literal)) == "credential_withheld"
    assert not path.exists()
    assert store_workflow(path, b"changed", sha(ordinary)) == "changed"
    assert not path.exists()
    assert store_workflow(path, reference, sha(reference)) == "cached"
    assert path.read_bytes() == reference


def test_study_transport_backoff_and_no_raw_authentication(monkeypatch):
    session = MagicMock()
    first = MagicMock(status_code=429, headers={"Retry-After": "2"})
    second = MagicMock(status_code=200)
    second.iter_content.return_value = [b'{"items":[]}']
    first.__enter__.return_value = first
    second.__enter__.return_value = second
    session.get.side_effect = [first, second, second]
    sleeps = []
    monkeypatch.setattr("study.collect_repos.time.sleep", sleeps.append)
    client = Collector(session, "synthetic-token")
    assert client.fetch(API + "/search/repositories") == {"items": []}
    assert sleeps == [2]
    raw = "https://raw.githubusercontent.com/owner/repo/main/.github/workflows/ci.yml"
    assert client.fetch(raw, raw=True) == b'{"items":[]}'
    assert session.get.call_args.kwargs["headers"] == {}
    assert not session.get.call_args.kwargs["allow_redirects"]

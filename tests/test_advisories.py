"""Mocked OSV lookup, offline mode and JSON enrichment checks."""

import json
from unittest.mock import MagicMock

import pytest

from app.advisories import OsvAdvisoryProvider
from app.parser.loader import parse_uses
from cli import main

ACTION = parse_uses("actions/checkout@v4.1.1")


def mock_response(payload=b"{}", status=200, headers=None):
    response = MagicMock(status_code=status, headers=headers or {})
    response.__enter__.return_value = response
    response.iter_content.return_value = [payload]
    return response


@pytest.mark.parametrize(("payload", "status", "expected", "ids"), [
    (b'{"vulns":[{"id":"GHSA-example-test-case"}]}', 200, "found", ("GHSA-example-test-case",)),
    (b"{}", 200, "none", ()),
    (b"temporary", 503, "unavailable", ()),
    (b"{", 200, "unavailable", ()),
    (b'{"vulns": {"id": "invalid"}}', 200, "unavailable", ()),
])
def test_advisory_response_and_cache(tmp_path, payload, status, expected, ids):
    session = MagicMock()
    session.post.return_value = mock_response(payload, status)
    provider = OsvAdvisoryProvider(online=True, cache=tmp_path, session=session)
    first = provider.lookup(ACTION)
    assert (first.status, first.ids) == (expected, ids)
    assert session.post.call_args.args == ("https://api.osv.dev/v1/query",)
    assert session.post.call_args.kwargs["json"] == {
        "package": {"name": "actions/checkout", "ecosystem": "GitHub Actions"},
        "version": "v4.1.1",
    }
    if expected in ("found", "none"):
        assert provider.lookup(ACTION) == first
        session.post.assert_called_once()
    else:
        assert not list(tmp_path.glob("*.json"))


def test_advisory_offline_rate_limit_and_sha(tmp_path, monkeypatch):
    session = MagicMock()
    sleeps = []
    monkeypatch.setattr("app.advisories.time.sleep", sleeps.append)
    provider = OsvAdvisoryProvider(cache=tmp_path, session=session)
    assert provider.lookup(ACTION).status == "not checked"
    session.post.assert_not_called()
    provider.online = True
    sha = "f" * 40
    session.post.side_effect = [mock_response(status=429, headers={"Retry-After": "2"}), mock_response()]
    assert provider.lookup(parse_uses("actions/checkout@" + sha)).status == "none"
    assert sleeps == [2]
    assert session.post.call_args.kwargs["json"] == {
        "package": {"name": "actions/checkout", "ecosystem": "GitHub Actions"},
        "commit": sha,
    }


def test_advisory_metadata_does_not_change_cli_score(tmp_path, capsys):
    path = tmp_path / "workflow.yml"
    path.write_text("on: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n"
                    "    steps:\n      - uses: actions/checkout@v4.1.1\n"
                    "      - uses: actions/setup-python@" + "f" * 40 + "\n", encoding="utf-8")
    args = ["scan", str(path), "--format", "json", "--chains"]
    assert main(args) == 0
    base = json.loads(capsys.readouterr().out)
    assert main([*args, "--advisories", "offline"]) == 0
    enriched = json.loads(capsys.readouterr().out)
    assert enriched["scoring"] == base["scoring"]
    assert all("advisories" not in f for f in base["findings"])
    matching = next(f for f in enriched["findings"] if f["rule_id"] == "R001")
    assert matching["advisories"]["status"] == "not checked"
    assert {item["action"] for item in enriched["action_advisories"]} == {
        "actions/checkout", "actions/setup-python",
    }

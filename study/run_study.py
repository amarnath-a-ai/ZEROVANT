"""Run the existing static detector, correlator and scorer over a cached study snapshot."""

import argparse
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path

from app.correlation import ChainCorrelator
from app.parser import WorkflowLoader
from app.rules import default_registry
from app.scoring import compute_scores
from study.collect_repos import CACHE, credential_signal

DATABASE = Path("instance/study.db")
SCHEMA = """
DROP TABLE IF EXISTS metadata;
DROP TABLE IF EXISTS repositories;
DROP TABLE IF EXISTS workflows;
DROP TABLE IF EXISTS findings;
DROP TABLE IF EXISTS chains;
CREATE TABLE metadata (method TEXT NOT NULL);
CREATE TABLE repositories (id TEXT PRIMARY KEY, score REAL);
CREATE TABLE workflows (id TEXT PRIMARY KEY, repository TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE findings (
    id TEXT PRIMARY KEY, workflow TEXT NOT NULL, rule TEXT NOT NULL,
    category TEXT NOT NULL, severity TEXT NOT NULL, line INTEGER NOT NULL, marker TEXT
);
CREATE TABLE chains (repository TEXT NOT NULL, kind TEXT NOT NULL);
"""


def scan_snapshot(cache, database):
    snapshot = json.loads((cache / "snapshot.json").read_text(encoding="utf-8"))
    database.parent.mkdir(parents=True, exist_ok=True)
    correlator = ChainCorrelator()
    loader = WorkflowLoader()
    rules = {rule.id: rule for rule in default_registry.list_rules()}
    method = dict(snapshot["method"])
    context_counts = Counter()
    source_counts = Counter()
    finding_count = 0
    with sqlite3.connect(database) as conn:
        conn.executescript("BEGIN;\n" + SCHEMA)
        for repo in snapshot["repositories"]:
            repo_id = repo["repo"]
            if not re.fullmatch(r"r[0-9]{3}", repo_id):
                raise ValueError("Invalid cached repository identifier.")
            context_counts[repo["status"]] += 1
            workflows, findings, chains = [], [], []
            for file in repo["files"]:
                source_counts[file["status"]] += 1
                if file["status"] != "cached":
                    continue
                name = file["file"]
                if not re.fullmatch(repo_id + r"-w[0-9]{3,4}\.yml", name):
                    raise ValueError("Invalid cached workflow identifier.")
                source = (cache / name).read_text(encoding="utf-8")
                if credential_signal(source):
                    conn.execute("INSERT INTO workflows VALUES (?, ?, ?)", (name, repo_id, "credential_withheld"))
                    continue
                result = loader.load_string(source, name)
                workflow = result.workflow
                if not result.is_valid or workflow is None:
                    conn.execute("INSERT INTO workflows VALUES (?, ?, ?)", (name, repo_id, "parse_failed"))
                    continue
                conn.execute("INSERT INTO workflows VALUES (?, ?, ?)", (name, repo_id, "scanned"))
                workflows.append(workflow)
                matches = default_registry.run_all(workflow)
                for index, match in enumerate(matches):
                    finding_count += 1
                    match.id = f"{name}-{index:04d}"
                    marker = "****" if match.rule_id == "R005" else None
                    conn.execute(
                        "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (f"F{finding_count:06d}", name, match.rule_id, rules[match.rule_id].category,
                         match.severity.value, match.line, marker),
                    )
                findings.extend(matches)
                chains.extend(correlator.correlate(matches, workflow=workflow))
            if workflows:
                score = compute_scores(findings, chains, workflows).repo_score
            else:
                score = None
            conn.execute("INSERT INTO repositories VALUES (?, ?)", (repo_id, score))
            conn.executemany(
                "INSERT INTO chains VALUES (?, ?)", ((repo_id, chain.chain_type.value) for chain in chains),
            )
        method.update({"repository_listing_statuses": dict(context_counts), "source_statuses": dict(source_counts)})
        conn.execute("INSERT INTO metadata VALUES (?)", (json.dumps(method),))
        scanned = conn.execute("SELECT COUNT(*) FROM repositories WHERE score IS NOT NULL").fetchone()[0]
        parsed = conn.execute("SELECT COUNT(*) FROM workflows WHERE status = 'scanned'").fetchone()[0]
        failures = conn.execute("SELECT COUNT(*) FROM workflows WHERE status = 'parse_failed'").fetchone()[0]
    print(f"Scanned {scanned} repositories and {parsed} workflows; {failures} workflow parse failures")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=CACHE)
    parser.add_argument("--database", type=Path, default=DATABASE)
    args = parser.parse_args()
    scan_snapshot(args.cache, args.database)


if __name__ == "__main__":
    main()

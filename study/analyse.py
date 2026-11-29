"""Aggregate a ZEROVANT study database without exposing source identities or evidence."""

import argparse
import csv
import json
import random
import sqlite3
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path

from app.correlation.chains import ChainType
from app.rules import default_registry
from app.rules.base import Severity
from study.collect_repos import CACHE, SEED
from study.run_study import DATABASE, scan_snapshot

RESULTS = Path("study/results")


def fraction(count, total):
    return round(100 * count / total, 2) if total else ""


def aggregate_scope(rows, dimension, keys, repositories, workflows):
    coverage = defaultdict(lambda: (set(), set()))
    for row in rows:
        repos, files = coverage[row[dimension]]
        repos.add(row["repository"])
        files.add(row["workflow"])
    return [
        (key, len(repos), fraction(len(repos), repositories), len(files), fraction(len(files), workflows))
        for key in sorted(keys)
        for repos, files in [coverage[key]]
    ]


def cooccurrences(rows):
    by_repo = defaultdict(set)
    for row in rows:
        by_repo[row["repository"]].add(row["rule"])
    pairs = Counter(pair for rules in by_repo.values() for pair in combinations(sorted(rules), 2))
    return sorted(((a, b, n) for (a, b), n in pairs.items()), key=lambda row: (-row[2], row[:2]))


def sample_findings(rows, minimum=40):
    """Take one random finding per observed rule, then sample remaining findings uniformly."""
    rng = random.Random(SEED)
    by_rule = defaultdict(list)
    for row in sorted(rows, key=lambda r: r["id"]):
        by_rule[row["rule"]].append(row)
    first = [rng.choice(by_rule[rule]) for rule in sorted(by_rule)]
    selected_ids = {row["id"] for row in first}
    pool = [row for row in sorted(rows, key=lambda r: r["id"]) if row["id"] not in selected_ids]
    return first + rng.sample(pool, min(max(0, minimum - len(first)), len(pool)))


def write_csv(path, header, rows):
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def validation_results(path, expected):
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    expected_ids = [(row["rule"], row["id"]) for row in expected]
    actual_ids = [(row["rule"], row["finding_id"]) for row in rows]
    if sorted(actual_ids) != sorted(expected_ids):
        raise ValueError("Validation sample does not match the deterministic sample for this snapshot.")
    outcomes = defaultdict(Counter)
    for row in rows:
        verdict = row["verdict"]
        if verdict not in ("true_positive", "false_positive", "uncertain"):
            raise ValueError("Invalid review verdict.")
        outcomes[row["rule"]][verdict] += 1
    return [
        (rule, sum(counts.values()), tp, fp, counts["uncertain"], fraction(tp, tp + fp),
         "small" if sum(counts.values()) < 5 else "")
        for rule, counts in sorted(outcomes.items())
        for tp, fp in [(counts["true_positive"], counts["false_positive"])]
    ]


def analyse(database, output, sample_only=False):
    with sqlite3.connect(database) as conn:
        conn.row_factory = sqlite3.Row
        method = json.loads(conn.execute("SELECT method FROM metadata").fetchone()[0])
        rows = conn.execute("""
            SELECT findings.*, workflows.repository
            FROM findings JOIN workflows ON findings.workflow = workflows.id ORDER BY findings.id
        """).fetchall()
        scores = [row[0] for row in conn.execute("SELECT score FROM repositories WHERE score IS NOT NULL")]
        statuses = dict(conn.execute("SELECT status, COUNT(*) FROM workflows GROUP BY status"))
        kinds = dict(conn.execute("SELECT kind, COUNT(DISTINCT repository) FROM chains GROUP BY kind"))
    sample = sample_findings(rows)
    if sample_only:
        for row in sample:
            print(row["id"], row["rule"], row["workflow"], row["line"], sep=",")
        return

    output.mkdir(parents=True, exist_ok=True)
    rules = default_registry.list_rules()
    workflow_count = statuses.get("scanned", 0)
    scope_header = ("key", "repos_affected", "repo_percent", "workflows_affected", "workflow_percent")
    coverage = {}
    for dimension, keys in (("rule", {r.id for r in rules}), ("category", {r.category for r in rules})):
        coverage[dimension] = aggregate_scope(rows, dimension, keys, len(scores), workflow_count)
        write_csv(output / f"by_{dimension}.csv", scope_header, coverage[dimension])
    severity = Counter(row["severity"] for row in rows)
    write_csv(output / "severity.csv", ("severity", "findings"), ((s.value, severity[s.value]) for s in Severity))
    write_csv(output / "chains.csv", ("chain_type", "repositories"),
              ((kind.value, kinds.get(kind.value, 0)) for kind in ChainType))
    bins = Counter(min(3, int(score) // 25) for score in scores)
    write_csv(output / "score_distribution.csv", ("score_interval", "repositories"),
              ((label, bins[i]) for i, label in enumerate(("[0,25)", "[25,50)", "[50,75)", "[75,100]"))))
    pairs = cooccurrences(rows)
    write_csv(output / "cooccurrence.csv", ("rule_a", "rule_b", "repositories"), pairs)
    review = validation_results(output / "validation_sample.csv", sample)
    if review:
        write_csv(output / "validation_by_rule.csv",
                  ("rule", "n", "true_positive", "false_positive", "uncertain", "classified_tp_percent", "sample_size"),
                  review)
    method.update({"repositories_scanned": len(scores), "workflows_scanned": workflow_count,
                   "workflow_parse_failures": statuses.get("parse_failed", 0),
                   "validation_seed": SEED, "validation_sample_size": sum(row[1] for row in review)})
    (output / "method.json").write_text(json.dumps(method, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    top = sorted(coverage["rule"], key=lambda row: (-row[1], row[0]))[:5]
    report = [
        "# ZEROVANT public workflow study", "",
        f"Scored **{len(scores)} repositories** and **{workflow_count} workflows**. "
        f"The scanner reported **{len(rows)} findings** across successfully parsed workflows.",
        f"Workflow parse failures: {statuses.get('parse_failed', 0)}. "
        f"Files withheld for credential screening: {method['source_statuses'].get('credential_withheld', 0) + statuses.get('credential_withheld', 0)}.",
        "", "Repository denominator: at least one successfully parsed workflow. "
        "Workflow denominator: successfully parsed workflows. A partial repository contributes only its available files.", "",
        "The five most prevalent rules by repository:", "",
        "| Rule | Repositories | Repository percent | Workflows | Workflow percent |",
        "|---|---:|---:|---:|---:|",
        *("| " + " | ".join(map(str, row)) + " |" for row in top),
        "", "Severity, chain frequency, score distribution and co-occurrence are in the accompanying CSV files. "
        "Co-occurrence counts repositories with both rules at least once.", "",
        "## Validation", "",
    ]
    if review:
        tp, fp, uncertain = (sum(row[index] for row in review) for index in (2, 3, 4))
        report.extend([
            f"The AI agent inspected {tp + fp + uncertain} findings from workflow text. "
            "The review was not independent.",
            f"Verdicts: {tp} true positive, {fp} false positive, {uncertain} uncertain. "
            f"Among classified findings, the false-positive share was {fraction(fp, tp + fp)}%. "
            "This is a stratified sample statistic. It does not estimate population recall.",
            "Per-rule counts and small-sample flags are in validation_by_rule.csv.",
        ])
    else:
        report.append("Source review is pending. No validation rate is reported.")
    report.extend([
        "", "## Ethics and limitations", "",
        "Selection favors popular repositories and is reproducible from the private local snapshot. "
        "Static findings describe configurations and cannot prove runtime reachability or actual permissions. "
        "Collection failures and excluded sources can affect the reported prevalence.", "",
        "Reports contain aggregate statistics and anonymous review references. "
        "Never verify suspected credentials by using them. Report credible issues privately through the "
        "maintainer's published security contact, without disclosing the credential.",
    ])
    (output / "report.md").write_text("\n".join(report) + "\n", encoding="utf-8")
    print(f"Aggregated {len(scores)} repositories, {workflow_count} workflows and {len(rows)} findings")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=DATABASE)
    parser.add_argument("--cache", type=Path, default=CACHE)
    parser.add_argument("--output", type=Path, default=RESULTS)
    parser.add_argument("--replay", action="store_true", help="Rebuild SQLite from the snapshot before aggregation.")
    parser.add_argument("--sample-only", action="store_true", help="Print anonymous review coordinates locally.")
    args = parser.parse_args()
    if args.replay:
        scan_snapshot(args.cache, args.database)
    analyse(args.database, args.output, args.sample_only)


if __name__ == "__main__":
    main()

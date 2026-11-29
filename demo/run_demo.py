"""Run a static scan/comparison over the project's synthetic chain corpus."""

import json
from pathlib import Path
from shutil import copyfile
from tempfile import mkdtemp

from app.pipeline import run_scan
from app.storage.repository import ScanRepository

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo"


def show_scan(label: str, scan: dict) -> None:
    print(f"\n{label}: risk {scan['repo_score']:.2f}/100, {scan['finding_count']} findings")
    for finding in scan["findings"]:
        print(f"  {finding['severity']} {finding['rule_id']} {finding['file_path']}:{finding['line_number']}")
    for chain_type in sorted({chain["chain_type"] for chain in scan["chains"]}):
        print(f"  Chain: {chain_type}")


def main() -> None:
    workspace = Path(mkdtemp(prefix="zerovant-demo-"))
    target = workspace / "repository" / ".github" / "workflows"
    target.mkdir(parents=True)
    for fixture in (DEMO / "vulnerable" / "workflows.txt").read_text(encoding="utf-8").splitlines():
        source = ROOT / fixture
        copyfile(source, target / source.name)

    db_path = workspace / "auditor.db"
    repository = ScanRepository(db_path)
    params = {"source_type": "local_directory", "repo_name": "zerovant-static-demo", "repository": repository}
    before_id = run_scan(target, ref="baseline", **params)
    before = repository.get_scan(before_id)
    show_scan("Baseline", before)

    # Replace the synthetic sample workflows, in the temporary directory only.
    fixed_source = DEMO / "fixed" / ".github" / "workflows" / "check.yml"
    for workflow in target.glob("*.yml"):
        copyfile(fixed_source, workflow)

    after_id = run_scan(target, ref="fixed", **params)
    after = repository.get_scan(after_id)
    show_scan("Fixed", after)

    change = repository.compare_scans(before_id, after_id)
    print(f"\nComparison: {change['fixed_count']} fixed, {change['new_count']} new, "
          f"{change['fixed_chains_count']} chains fixed, risk delta {change['score_delta']:+.2f}")
    print("History:")
    for record in repository.get_history(before["repo_id"]):
        print(f"  {record['ref']}: {record['finding_count']} findings, risk {record['repo_score']:.2f}/100")
    print(f"Demo database: {db_path}")
    published_study = ROOT / "study" / "results" / "method.json"
    if published_study.is_file():
        method = json.loads(published_study.read_text(encoding="utf-8"))
        print(f"Published public study: {method['repositories_scanned']} repositories, "
              f"{method['workflows_scanned']} workflows")

    if len({chain["chain_type"] for chain in before["chains"]}) != 10 or after["findings"] or after["chains"]:
        raise SystemExit("Demo regression: expected all 10 chain types and a clean fixed scan")


if __name__ == "__main__":
    main()

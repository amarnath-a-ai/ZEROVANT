"""Audit two public, patched advisory pairs as inert YAML with the frozen analyzer."""
import argparse
import hashlib
import json
from pathlib import Path

from app.analysis import analyze_workflows
from app.parser import load_workflows
from benchmark.research_holdout import read_public

CASES = [
    ("release-check", "ipdxco/unified-github-workflows", ".github/workflows/release-check.yml",
     "e08e90c46d931f457e5d8e292ffa988c0c0b5b70", "v1.0.44",
     "https://securitylab.github.com/advisories/GHSL-2026-229_ipdxco_unified-github-workflows/"),
    ("commit-dist", "actions/attest", ".github/workflows/commit-dist.yml",
     "60c80190bb1a4fb35e5724ede753db5656412b68", "df58aac",
     "https://securitylab.github.com/advisories/GHSL-2026-225_actions_attest/"),
]


def acquire(folder):
    folder.mkdir(parents=True, exist_ok=True)
    lock = folder / "manifest.json"
    if lock.exists():
        raise FileExistsError("The input manifest is already frozen")
    manifest = []
    for name, repo, path, before, fix, advisory in CASES:
        revision = json.loads(read_public(f"https://api.github.com/repos/{repo}/commits/{fix}", 512_000))["sha"]
        case = {"id": name, "path": path, "advisory": advisory, "patched_ref": fix, "files": {}}
        for label, sha in (("before", before), ("after", revision)):
            url = f"https://raw.githubusercontent.com/{repo}/{sha}/{path}"
            blob = read_public(url, 128_000)
            (folder / f"{name}-{label}.yml").write_bytes(blob)
            case["files"][label] = {"url": url, "sha256": hashlib.sha256(blob).hexdigest()}
        manifest.append(case)
    lock.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def evaluate(folder):
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    observations = []
    for case in manifest:
        for phase, metadata in case["files"].items():
            data = (folder / f"{case['id']}-{phase}.yml").read_bytes()
            if hashlib.sha256(data).hexdigest() != metadata["sha256"]:
                raise ValueError("Snapshot digest mismatch")
            [parsed] = load_workflows(data.decode("utf-8-sig"), file_path=case["path"])
            if not parsed.is_valid:
                raise ValueError(f"Unable to parse {case['id']} {phase}")
            findings, _, _ = analyze_workflows([parsed.workflow])
            observations.append({
                "id": case["id"], "variant": phase,
                "findings": [{"rule": finding.rule_id, "line": finding.line} for finding in findings],
            })
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--acquire", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.acquire:
        acquire(args.folder)
    else:
        if args.output is None:
            parser.error("--output is required for evaluation")
        args.output.write_text(json.dumps(evaluate(args.folder), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

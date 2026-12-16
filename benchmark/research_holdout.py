"""Score pinned public advisory snapshots as inert YAML. Never run workflows."""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.request import Request, urlopen

from benchmark.advisory_accuracy import observe, score

CASES = (
    ("tapo", "JurajNyiri/HomeAssistant-Tapo-Control",
     "2a3b80ff128ddf4f410c97dd47a94343792ce43c", ".github/workflows/issues.yml", 20, 23,
     "https://github.com/JurajNyiri/HomeAssistant-Tapo-Control/security/advisories/GHSA-xccg-43hx-c846"),
    ("cross-platform", "cross-platform-actions/action",
     "ea726d530dccdfcb938df8b87a9bc1cdea564019", ".github/workflows/release.yml", 1, None,
     "https://github.com/cross-platform-actions/action/security/advisories/GHSA-928q-63gf-mc2x"),
)


def read_public(url, limit):
    request = Request(url, headers={"User-Agent": "ZEROVANT-offline-evaluation"})
    with urlopen(request, timeout=25) as response:
        content = response.read(limit + 1)
    if len(content) > limit:
        raise ValueError("Public artifact exceeded size limit")
    return content


def acquire(folder):
    folder.mkdir(parents=True, exist_ok=True)
    lock = folder / "manifest.json"
    if lock.exists():
        raise FileExistsError("Holdout manifest already frozen")
    cases = []
    for identifier, repo, fix, path, start, end, source in CASES:
        commit = json.loads(read_public(f"https://api.github.com/repos/{repo}/commits/{fix}", 512_000))
        [parent] = commit["parents"]
        if commit["sha"] != fix:
            raise ValueError("Unexpected patch revision")
        case = {"id": identifier, "split": "external", "path": path, "source": source, "rule": "R004"}
        for variant, revision in (("before", parent["sha"]), ("after", fix)):
            url = f"https://raw.githubusercontent.com/{repo}/{revision}/{path}"
            blob = read_public(url, 128_000)
            lines = [start, end] if variant == "before" and end else [1, len(blob.splitlines())]
            (folder / f"{identifier}-{variant}.yml").write_bytes(blob)
            case[variant] = {"url": url, "sha256": hashlib.sha256(blob).hexdigest(), "lines": lines}
        cases.append(case)
    lock.write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--acquire", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--zizmor", type=Path)
    parser.add_argument("--actionlint", type=Path)
    args = parser.parse_args()
    if args.acquire:
        acquire(args.folder)
        return
    manifest = json.loads((args.folder / "manifest.json").read_text(encoding="utf-8"))
    rows = [observe(case, variant, args.folder, args.zizmor, args.actionlint)
            for case in manifest for variant in ("before", "after")]
    tools = ["zerovant"] + [tool for tool in ("zizmor", "actionlint") if getattr(args, tool)]
    report = {"cases": rows, "metrics": {tool: score(rows, tool) for tool in tools}}
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["metrics"]))


if __name__ == "__main__":
    main()

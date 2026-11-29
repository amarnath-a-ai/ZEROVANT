# Local demonstration

The demo reuses existing synthetic test fixtures. The fixed version is a hand-hardened replacement workflow. The demo does not automatically apply generated fixes.

1. Run `sh demo/run_demo.sh` or `powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1` after installing the project. Use the printed database path for the rest of the walkthrough. Every run creates a fresh working directory and two real scans.
2. Explain that the baseline layout is assembled from the synthetic fixtures listed in `vulnerable/workflows.txt`. The layouts are scanner inputs only. The demo then replaces those temporary workflow definitions with the hardened verification workflow under `fixed/`. The replacement models a clean verification job and is not a behavior-preserving patch for every fixture.
3. Read out the baseline chain types, finding count, and risk score. The runner verifies ten distinct chain types in the baseline and a clean fixed scan. Point out the comparison and the two history records.
4. Set `DATABASE_PATH` to the printed path and start `python run.py` in that same terminal. In PowerShell use `$env:DATABASE_PATH = '<printed path>'`. In a POSIX shell use `export DATABASE_PATH='<printed path>'`. Open the local dashboard.
5. In Overview, open the baseline scan. In Findings, pick an item and explain its source line and suggested remediation. In Attack Graph, select a chain and explain how separate findings contribute to one exposure. In Comparison, select the demo repository and compare Baseline to Fixed.
6. For screenshots, capture the baseline findings page, one selected attack graph, and the comparison page. Use the browser screenshot tool or OS capture tool after content finishes loading. Hide the address bar or other windows if they display private paths or data. Keep recorded scores tied to the run shown in the screenshots.

The temporary directory remains available for opening the database after the script exits. It contains only the synthetic workflow copies and their results. Delete it when the demo is over.

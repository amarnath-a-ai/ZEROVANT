# Installation and usage

Follow the commands in [the README](../README.md) to create a Python 3.11 environment and verify the installation. Run the remaining commands from the repository root with that environment on PATH.

- `python cli.py scan path/to/workflow.yml` scans one local file. A repository directory containing `.github/workflows` is also accepted.
- `python cli.py scan --repo owner/repository --format sarif` emits a machine-readable report. Use `--chains` for chain details in JSON, `--explain` for explanations, and `--save` to store results in SQLite.
- `python cli.py scan .github/workflows --exit-code` runs the same local audit as CI.
- `python run.py` launches the local Flask dashboard on `127.0.0.1` with debugging disabled. The default port is 5000. Set `PORT` in the process environment to choose another port.
- The dashboard and scan API have no built-in user authentication. Do not expose them publicly. Use loopback or a trusted authentication and access-control boundary.
- Use `DATABASE_PATH` to point the server at an alternate SQLite database. On Windows, choose a directory with an NTFS ACL that grants access only to the operator and applicable system accounts.
- Set `GITHUB_TOKEN` in the process environment if authenticated GitHub access is needed. Grant the minimum read-only repository permissions. The application can expose private scan results to anyone who can reach it, so restrict access accordingly.
- Set `GITHUB_WEBHOOK_SECRET` in the environment to enable the webhook. Use a dedicated high-entropy secret per operator deployment. Configure the callback path and JSON content type as described in [the API reference](api.md).
- For CLI-only LLM enrichment, set `ANTHROPIC_API_KEY` and pass `--explain --llm`. Review the [security review](security_review.md) before enabling external enrichment.
- Run `python benchmark/run_benchmark.py` from the repository root for the evaluation. To reproduce the Zizmor cohort, install Zizmor 1.32.0 separately and make it available on PATH. Without it, comparison rows are marked unavailable.

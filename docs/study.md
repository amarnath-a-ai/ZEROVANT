# Public GitHub Actions workflow study

## Method

On November 29, 2026 (UTC), the collector queried public, non-fork, non-archived repositories with at least 1,000 stars in five languages. Each API query asked for the first 50 repositories sorted by stars. The collector drew 24 per language using Python's seeded random generator, removed duplicates between language pools, and interleaved the selected strata. It recorded the exact queries, API version, seed, collection date and anonymous request budget in [method.json](../study/results/method.json). Search results can change over time. The cached snapshot fixes the actual inputs for offline replay. [GitHub search API](https://docs.github.com/en/rest/search/search) · [GitHub rate-limit API](https://docs.github.com/en/rest/rate-limit/rate-limit)

This process did not inherit `GITHUB_TOKEN` and used public access. Of 120 selected repositories, the anonymous API budget permitted 60 listings. Six returned 404 for the workflow directory. The collector verified downloaded YAML against the Git blob identifier from the listing and withheld 15 files with credential-like signals. These signals are not confirmed credentials. The scan stored anonymous workflow IDs, rule IDs, line numbers, severities, chain types, and repository scores in a separate SQLite database. It omitted raw finding evidence. A plaintext-credential marker uses four asterisks and stores no credential characters.

## Results

The scanner scored **54 repositories and 843 workflows**, reported **6,858 rule findings**, and recorded **zero parse failures**. A repository enters the denominator when at least one cached workflow parses successfully. Workflows withheld before analysis are outside both the finding counts and the workflow denominator. The most prevalent rule was missing job timeouts, which affected 52 repositories and 632 workflows. Credential persistence was the most frequent chain type by repository, appearing in 44 repositories. See the [aggregate report and CSV index](../study/results/report.md) and [chain counts](../study/results/chains.csv).

## Source review

The AI agent reviewed 40 sampled findings against the cached workflow text. The review was not independent. It drew one random finding per observed rule, then filled the remaining slots uniformly from the remaining findings, which gave higher-volume rules more opportunities to be sampled. The seed was 20261129.

The review found **31 true positives, 6 false positives and 3 uncertain**. Excluding uncertain cases, 31 of 37 classified findings (83.78%) were supported and 6 of 37 (16.22%) were false positives. These are statistics for the classified sample. They do not establish a corpus-wide false-positive rate or recall. A true positive confirms the static condition at the applicable rule's boundary. For example, an omitted permission block does not prove the repository has permissive defaults. [Anonymous reviewed sample and inspected line ranges](../study/results/validation_sample.csv) · [Per-rule counts and small-sample flags](../study/results/validation_by_rule.csv)

## Reproduce

Run from the repository root in the project's Python environment.

```sh
python -m study.collect_repos
python -m study.analyse --replay
```

The first command performs public, read-only GitHub requests and expects a new cache directory. It reads an optional `GITHUB_TOKEN` only from the process environment. The second command is network-free and recreates `instance/study.db` and the aggregate results from the snapshot. Use it alone to reproduce the published run with its original local cache. A fresh collection needs a fresh source review. Use `--cache` and `--output` with distinct directories for a new snapshot and report so an old validation sample cannot be reused by mistake. Run `python -m study.analyse --sample-only` to obtain the anonymous review coordinates.

## Ethics and limitations

The results favor high-star, active repositories with a detectable workflow directory. They are not representative of all GitHub projects. Credential screening can omit benign files and does not detect every credential format. Source text cannot establish repository defaults, environment review requirements, the contents of referenced scripts, or whether a runtime path is reachable. Many per-rule validation samples contain fewer than five findings. The original cache and database are local and ignored by Git.

Keep repository identities and proof-of-concept details out of public reports. Treat withheld credential indicators as requiring private review. Do not use or test a suspected credential. Use the maintainer's published security contact for any independently confirmed issue.

## Optional advisory enrichment

Opt-in JSON CLI output includes an `action_advisories` inventory of distinct external references, including actions with no static finding. An `advisories` object also appears on findings tied to an unambiguous action reference. Default scans make no advisory requests. `--advisories offline` adds the status `not checked`. `--advisories online` sends the dependency's owner/name and version or commit to OSV. The provider uses `POST /v1/query`, the documented `GitHub Actions` ecosystem, and the OSV version or commit field. It caches only identifiers for one day in ignored local storage. Rate limits, malformed responses and upstream failures are surfaced as `unavailable`. Successful empty results are `none`. Advisory metadata is attached after scoring and never changes existing severity, findings, chain detection, or score. [OSV query API](https://google.github.io/osv.dev/post-v1-query/) · [OSV ecosystem schema](https://ossf.github.io/osv-schema/#defined-ecosystems)

The GitHub global advisory REST API also documents `ecosystem=actions` and `affects=package@version`. This implementation uses one provider, OSV, for both tag and commit queries. Coverage depends on the provider's indexed advisories and version mapping. Editable branches, local actions, and dynamic expressions are left unchecked. Review advisory metadata before using it in triage. [GitHub global advisories API](https://docs.github.com/en/rest/security-advisories/global-advisories)

```sh
python cli.py scan .github/workflows --format json --advisories offline
python cli.py scan .github/workflows --format json --advisories online
```

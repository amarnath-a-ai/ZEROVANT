# ZEROVANT public workflow study

Scored **54 repositories** and **843 workflows**. The scanner reported **6858 findings** across successfully parsed workflows.
Workflow parse failures: 0. Files withheld for credential screening: 15.

Repository denominator: at least one successfully parsed workflow. Workflow denominator: successfully parsed workflows. A partial repository contributes only its available files.

The five most prevalent rules by repository:

| Rule | Repositories | Repository percent | Workflows | Workflow percent |
|---|---:|---:|---:|---:|
| missing-timeout | 52 | 96.3 | 632 | 74.97 |
| R002 | 49 | 90.74 | 361 | 42.82 |
| R010 | 49 | 90.74 | 522 | 61.92 |
| persist-credentials | 44 | 81.48 | 300 | 35.59 |
| permissions-overbroad-job | 40 | 74.07 | 236 | 28.0 |

Severity, chain frequency, score distribution and co-occurrence are in the accompanying CSV files. Co-occurrence counts repositories with both rules at least once.

## Validation

The AI agent inspected 40 findings from workflow text. The review was not independent.
Verdicts: 31 true positive, 6 false positive, 3 uncertain. Among classified findings, the false-positive share was 16.22%. This is a stratified sample statistic. It does not estimate population recall.
Per-rule counts and small-sample flags are in validation_by_rule.csv.

## Ethics and limitations

Selection favors popular repositories and is reproducible from the private local snapshot. Static findings describe configurations and cannot prove runtime reachability or actual permissions. Collection failures and excluded sources can affect the reported prevalence.

Reports contain aggregate statistics and anonymous review references. Never verify suspected credentials by using them. Report credible issues privately through the maintainer's published security contact, without disclosing the credential.

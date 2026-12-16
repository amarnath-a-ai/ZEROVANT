# Evidence and scope register

Literature evidence is in LITERATURE.md. Baseline source is v1.2.1. The first
table records the original research plan. Current status appears in the candidate
assessment below. Independent second-reviewer annotation remains open.

| Opportunity and evidence | Existing implementation | Proposed bounded work | Status / validation |
|---|---|---|---|
| Pipeline trust transitions (Pan et al., IEEE TDSC; paper abstract); concrete cross-step misses in the local advisory report | `app/rules/r_script_injection.py` follows declared env but not command files/outputs | Symbolic provenance through step IDs, outputs, env files, job outputs and needs; documented public-data action summaries | Unresolved; first priority; advisory development pairs plus negative controls, separate holdout and ablation |
| SBOM path inconsistency explicitly reported by Kanemoto et al., Sec. VI.A | Action pinning and artifact checks; no SBOM producer/consumer model | Literal paths and stages as separate posture evidence, no risk for missing optional controls | Unresolved; synthetic pairs and source-pinned SBOM cases needed |
| SBOM temporal regressions (Kanemoto et al., Sec. VIII) | Scan comparison, persistent/recurring findings and PostgreSQL monitoring already implemented | Verify reuse and expose stage changes only if stage analysis is validated | Partially addressed; inspect comparison tests before extending |
| Comparative validation weakness identified by Bautista Ramos and Yoo, conclusion | Frozen and advisory evaluators with recorded comparator versions | Freeze protocol, separate split units, rerun identical comparator scope, retain failures | Partially addressed; no independent reviewer or final holdout yet |
| Syntax/semantic representations in SySeVR | Bounded parser and contextual rules; no ML required | Symbolic propagation is an engineering hypothesis, not replication of its deep-learning system | Partially addressed; full-text methods review pending; no copied code/dependency |
| Dynamic package behavior in DySec | Static workflow analysis only | Document unsupported runtime behavior | Outside scope; never execute malicious packages |
| Runner trust boundary | `r_self_hosted_runner.py`, conditions/effective permissions, runner-persistence chain | Inspect and test trigger/credential conjunction; no runtime runner audit | Partially addressed; no demonstrated code gap yet |
| Activity-sensitive controls | Existing deploy classification and reusable-call exclusions | Preserve; investigate only reproducible misclassification | Partially addressed; do not infer obligations from names alone |
| Control-to-remediation traceability | Rule IDs, evidence, templates and two validated deterministic edits | Link flow evidence to existing R004 recommendation; do not auto-patch semantics | Partially addressed; validation tests required |

Paper omissions alone do not establish gaps. No paper is claimed to promise a
complete GitHub Actions scanner. Baseline known misses become development evidence
when used for implementation. Proposed holdouts cannot repair that contamination.

## Assessment for candidate review

| Reference | Supported research opportunity | Implementation and evidence | Status and boundary |
|---|---|---|---|
| [1] Pan et al. | Model trust transitions within pipelines | `app/rules/dataflow.py`, R004, parser bindings, 23 focused tests, and two recovered development flows | **Partially addressed.** Symbolic shell subset, no full control-flow or cross-workflow artifact provenance |
| [2] Kanemoto et al. | Compare generation and consumer paths and track stage changes | `app/sbom_paths.py` compares explicit paths in adjacent steps. Nine regression cases cover the discrepancy and excluded inputs. | **Partially addressed.** Dynamic, non-adjacent, and inter-job paths and longitudinal stages remain open |
| [3] Bautista Ramos and Yoo | Strengthen comparative empirical validation | Frozen corpus, offline advisory comparison and separate externally labeled holdout, with identical scoped decisions | **Partially addressed.** Two holdout families and no independent human adjudication |
| [4] Mehedi et al. | Observe behavior missing from static views | Static parser and bounded analysis deliberately avoid package/workflow execution | **Outside scope.** Runtime package and malware detection unimplemented |
| [5] Shahin et al. | Report context for secure CI/CD practices | R004 job/step/line and symbolic evidence, reporting and interface regression suites | **Partially addressed.** No organization-wide deployment assurance |
| [6] Li et al. | Use semantic dependencies beyond surface syntax | Ordered provenance propagation, fromJSON depth bound, output and needs regressions, warm ablation | **Fully addressed for the tested propagation channels.** Full shell semantics, cross-language and runtime behavior remain unresolved |

The holdout measured direct interpolation decisions. It supplied separate evidence
for existing coverage and did not measure a novel cross-step recall gain.

The subsequent cross-step audit found **unresolved** output-record integrity and
artifact-to-branch provenance. Both misses are recorded in RESULTS.md. No
engine changes were made to fit either external pair.

## Focused refinement

| Gap | Evidence and implementation | Remaining limitation |
|---|---|---|
| Command-file record integrity | GitHub documents line-delimited command-file records. `command_record_evidence` links a recognized raw write to a previously observed sibling key and an evaluation sink. Six authored controls cover both channels and safe alternatives. | **Partially addressed.** The GHSL-2026-229 development repeat still misses the source and interpreter transitions. |
| Cross-workflow artifact provenance | GitHub documents workflow-run identities and artifact linkage. `artifact_boundary_evidence` requires the named producer, matching single-file artifact, triggering run, explicit write permission and observed checkout input. Seven authored controls cover exact evidence and abstention. | **Partially addressed.** GHSL-2026-225 still misses the full path with both workflows supplied. |

See [focused refinement methods and data](BOUNDARY_REFINEMENT.md).

The final architectural review classifies both end-to-end mechanisms as
**unresolved and deferred**. Existing prototypes cover the documented fixture
patterns. The required analysis and input contracts are listed in
[ARCHITECTURAL_ASSESSMENT.md](ARCHITECTURAL_ASSESSMENT.md).

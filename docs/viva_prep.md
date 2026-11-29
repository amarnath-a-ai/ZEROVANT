# Viva preparation

Each component below is a standalone speaking page. Use a fixture or a demo scan as the concrete example.

## 1. YAML parser

Inputs arrive from local files, GitHub, or pasted text. The parser composes YAML nodes with source marks and builds a typed workflow → job → step model. It normalizes root triggers and keeps source locations even when a job has optional properties. The loader bounds bytes, syntax depth, aliases and expanded nodes. Pasted text never goes through file discovery.

**Why compose nodes?** A plain dictionary loses the location used by findings and remediation. **How do aliases remain safe?** The parser budgets composition and separately walks the expanded graph under depth and node limits. **What does it not evaluate?** Actions expressions and shell scripts remain text.

## 2. Rules

Rules implement a shared evaluate contract and produce findings with evidence, severity, source marks and a stable fingerprint. The registry runs each rule on the same workflow model and redacts known credential patterns before presentation. An example is a mutable action reference flagged at its `uses` location.

**Why use deterministic rules?** The same inputs produce auditable results. **Why can a pinned action still be flagged?** Pinning controls changeability. Publisher trust, runtime behavior and known advisories are distinct checks. **What can create false positives?** Hidden organization settings and dynamic conditions can change the effective context.

## 3. Correlation

Registered chain definitions describe prerequisite rule patterns and conditions. The correlator forms scoped groups, tests the conditions, and produces a directed graph from trigger through exposure to impact. The graph encodes a possible sequence for remediation planning. An unrelated finding in a different job contributes only if the chain definition permits that scope.

**Why preserve standalone findings?** A real issue can exist without a supported chain. **What does 10/10 mean?** The engine emitted the ten annotated chain types in the benchmark, a capability separate from single-rule recall. **How is scope chosen?** It follows the declared same-job or workflow requirements.

## 4. Risk scoring

Start from severity, multiply by trigger context, and cap the finding at 10. A chain weights its highest finding and adds a smaller contribution from the rest, capped again. Sort the chain and standalone items by score, then apply rank decay within a complement product to get 0–100.

**Why rank decay?** It limits the contribution of many minor findings. **How do you avoid double counting?** Chain member findings are excluded from standalone aggregation. **What does a score of 80 mean?** It is a deterministic ranking value under the chosen weights, not an 80 percent probability of compromise.

## 5. Explainability

Template explanations use the rule and source location to explain the issue and suggest remediation. Mechanical patches are text diffs for human review. Optional model enrichment sees bounded, redacted text and is validated before display. On failure, the deterministic template remains available.

**Can the model change a score?** No. Scores are computed upstream. **Can the model apply fixes?** No. The system presents a suggestion. **What is the main residual risk?** Free-text model output can still be inaccurate or inappropriate to workflow intent.

## 6. Storage and comparison

SQLite stores a complete scan transaction with findings, chains and explanations tied to repository and scan IDs. Comparisons use fingerprints to derive introduced, resolved and persisting findings. The demo writes two actual scan records so history and comparison share the same data.

**Why SQLite?** It provides transactions and portable local persistence without a service dependency. **What happens when a scan write fails?** The scan transaction rolls back. **Why are line numbers excluded from fingerprints?** Inserting comments should not turn an existing finding into a new one.

## Outside scope

Runtime exploitation, dynamic expression and shell evaluation, cross-repository action expansion, secret verification, organization and cloud configuration discovery, and guaranteeing remediation correctness are outside this project's scope.

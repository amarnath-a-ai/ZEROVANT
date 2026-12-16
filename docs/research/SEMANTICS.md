# Static semantics review

The parser records step identifiers and job outputs. R004 supplements its existing
direct matches with symbolic provenance. Sources include recognized event inputs
and a narrow summary of public pull-request metadata. The core analysis maintains
local symbol tables and follows declared producer dependencies. Scan output
contains symbolic expressions and existing R004 locations. Fixtures and fetched
workflow files remain text inputs throughout.

| Boundary | Supported behavior | Residual uncertainty |
|---|---|---|
| Expressions | Direct environment and output references, narrow JSON projections, fixed nesting depth | Arbitrary functions, dynamic lookup, and cases past the depth cap |
| Shell evaluation | Known Bash-like shapes, explicit evaluation sinks, simple variable and command-file transfers | Shell grammar, aliases, dynamic commands, heredocs and multiline outputs |
| Conditional execution | Skip literal false on the provenance pass, conservatively join recognized uncertain writes | No complete path feasibility, nested branch model, or event-sensitive control-flow graph |
| Files and actions | Symbolic literal paths and narrow action summaries | Filesystem aliasing, incidental overwrites, arbitrary action versions, and cross-workflow artifacts |
| Dependency graph | Ordered declared job dependencies, bounded unresolved cycles | Runtime matrix expansion and reusable workflow semantics |

No behavior changes were made after selecting the holdout. Misalignment in
diagnostic line mapping was corrected using the published vulnerable range and its
YAML block header, with both score versions retained. The scanner's held-out
false-negative count therefore depends on the documented location convention.

The second holdout tested distinct cross-step mechanisms. The frozen analyzer
missed both: one requires modeling command-file record integrity and an
interpreter's arguments, and the other requires tracking untrusted artifact
metadata into a privileged branch operation. A general artifact warning occurs
on both sides of the second pair. These limitations stay out of the supported
provenance claim. See [the new holdout](RESULTS.md#unseen-cross-step-advisory-audit).

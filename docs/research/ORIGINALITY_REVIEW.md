# Academic originality and citation review

This manual review covers the manuscript, formal bibliography, literature survey,
traceability matrix, and experimental claims. It compares the cited claims
against the publisher records, accessible text, and local experiment artifacts.
It provides no numerical similarity score or certification of authorship.

| Reference | Publisher record and verified journal identity | Claim assessed |
|---|---|---|
| [1] Pan et al. | [IEEE Computer Society](https://www.computer.org/csdl/journal/tq/2024/01/10061526/1Lk419Rz7zi), TDSC 21(1), 403–418, 2024 | The abstract describes pipeline attack surfaces and empirical validation. The new flow analysis is a local implementation study. |
| [2] Kanemoto et al. | [IEEE Xplore](https://ieeexplore.ieee.org/abstract/document/11543245), IEEE Access 14, 100780–100792, 2026 | The empirical workload and frequency of path mismatches belong to the cited paper. Its proposed checker motivates the new local prototype. |
| [3] Bautista Ramos and Yoo | [IEEE Xplore](https://ieeexplore.ieee.org/document/11050425/), IEEE Access 13, 191959–191979, 2025 | Review findings support the need for comparable empirical validation. |
| [4] Mehedi et al. | [IEEE Xplore](https://ieeexplore.ieee.org/document/11352995/), TIFS 21, 1316–1331, 2026 | Dynamic package evaluation has different inputs and endpoints. No performance or accuracy ranking against ZEROVANT is supported. |
| [5] Shahin et al. | [IEEE Xplore](https://ieeexplore.ieee.org/abstract/document/7884954/footnotes), IEEE Access 5, 3909–3943, 2017 | The review motivates contextual reporting and secure tooling. |
| [6] Li et al. | [IEEE Xplore](https://xplorestaging.ieee.org/document/9321538/references), TDSC 19(4), 2244–2258, 2022 | C/C++ semantic representations motivate capturing dependencies. The model, evaluation, and dataset belong to the cited work. |

The six journal identities were rechecked using publisher records, including
indexed publisher records where direct access returned automated-access
challenges, together with saved publisher-deposited DOI metadata. The survey
labels abstract-only and manuscript access. It cites the IEEE publication when
using an accessible author manuscript. Advisory and action documentation links
serve as technical evidence outside the formal journal bibliography.

The manuscript paraphrases prior research and places citations alongside the
claims. The manual comparison found no unattributed passage in those reviewed
claims. The review did not search all published literature or private submissions.
Third-party advisory snapshots are retrieved as inert text by immutable URL and
SHA-256. They are external data, with attribution in the manifests.

The original contributions are the local bounded provenance implementation, the
prototype comparison of explicit adjacent SBOM paths, and the measurements in
RESULTS.md. Externally documented labels, action input contracts, established
tools and the existing ZEROVANT scanner are inputs to that work. Cross-workflow
artifact provenance, output-record integrity, broader SBOM matching, and larger
independently adjudicated samples are future work. No first-of-its-kind,
population-level accuracy, or comparative superiority claim is supported.

The earlier direct-interpolation holdout retains its original and corrected line
matching. The new cross-step audit uses advisory-specific mechanisms as its
decision unit and discloses the generic alert emitted on both attest revisions.
These experiments have different decision units and remain separate.

At completion, the architectural assessment is the project's interpretation of
existing implementation and observed misses. It is an engineering judgment,
with the proposed infrastructure classified as future work. The benchmark
labels, third-party findings and platform contracts retain their original
attribution. See [assessment](ARCHITECTURAL_ASSESSMENT.md) and
[completion report](COMPLETION_REPORT.md).

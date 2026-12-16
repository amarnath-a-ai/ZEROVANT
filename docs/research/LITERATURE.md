# IEEE journal literature survey

This register resumes the saved literature investigation. Bibliographic fields and
authors are preserved in `literature-metadata.json`, obtained from publisher DOI
registrations. This is not a completed six-paper full-text review. Direct Xplore
retrieval was restricted for some records; metadata confirmation must not be
represented as reading the methodology or author-acknowledged limitations.

## Eligibility decision

Select papers 1–6 for the minimum IEEE journal set; retain paper 7 as supplementary.
All six are journal articles in IEEE Access, TDSC or TIFS, not proceedings or
magazines. Two older articles are explicitly retained as background. Recent
original experimental papers are 1, 2 and 4; papers 3 and 5 are reviews, and 6 is
original research with a 2022 issue date. Do not describe all six as recent
original research. Full author lists and issue metadata are in BIBLIOGRAPHY.md.

Publisher evidence rechecked during continuation:

- Ambush: IEEE Computer Society journal record identifies volume 21, pages
  403–418 and the DOI. Its abstract describes over 320,000 repositories and five
  attack case studies. https://www.computer.org/csdl/journal/tq/2024/01/10061526/1Lk419Rz7zi
- SySeVR: indexed official IEEE record identifies TDSC 19(4), 2244–2258 and
  early publication in 2021. Its abstract reports syntax/semantic representations
  and 15 vulnerabilities across four products, seven previously unknown.
  https://xplorestaging.ieee.org/document/9321538/references
- SBOM, DevOps review, DySec and the continuous-practices review have indexed
  official Xplore records at the pointers below. Direct retrieval can fail even
  when indexed metadata is available. The shared Xplore heading “Journals &
  Magazine” is not the publication type; the named journal establishes eligibility.

The seventh record currently presents an automated-access challenge. Do not bypass
it or count its unread page as direct verification. Its DOI metadata and accessible
CC-BY article remain supporting evidence, with detailed extraction pending.

The six-paper bibliographic eligibility gate is supported by these publisher
records and the saved DOI metadata. The complete methodological/full-text survey
gate remains open. No inaccessible limitations or future-work claims are invented.

| Paper | Journal / issue year | DOI | Evidence and research use |
|---|---|---|---|
| Ambush From All Sides: Understanding Security Threats in Open-Source Software CI/CD Pipelines | TDSC 21(1), 403–418, 2024; early online 2023 | 10.1109/TDSC.2023.3253572 | IEEE Computer Society record and abstract; motivates pipeline trust-boundary analysis. Full experimental details and explicit limitations pending accessible full text. |
| An Empirical Study of SBOM Usage Through GitHub Actions | Access 14, 100780–100792, 2026 | 10.1109/ACCESS.2026.3698914 | Indexed Xplore record and legally accessible CC-BY text inspected in prior investigation. Distinguishes SBOM generation/publication/signing/analysis and reports path inconsistencies. Supports investigating literal producer/consumer paths, not scoring absent optional controls as vulnerabilities. |
| Cybersecurity in DevOps Environments: A Systematic Literature Review | Access 13, 191959–191979, 2025 | 10.1109/ACCESS.2025.3582892 | Indexed Xplore record and accessible accepted manuscript. Review of 62 studies; conclusion supports stronger comparative empirical validation. It is a review, not original scanner evaluation. |
| DySec: A Machine Learning-Based Dynamic Analysis for Detecting Malicious Packages in PyPI Ecosystem | TIFS 21, 1316–1331, 2026 | 10.1109/TIFS.2026.3654388 | Indexed publisher abstract; dynamic package behavior with eBPF/ML. Full text unavailable in saved evidence. Runtime package execution is outside ZEROVANT's static-analysis scope. |
| Continuous Integration, Delivery and Deployment: A Systematic Review on Approaches, Tools, Challenges and Practices | Access 5, 3909–3943, 2017 | 10.1109/ACCESS.2017.2685629 | Indexed publisher abstract; older background review, not a recent original experimental contribution. Retain only with this limitation. |
| SySeVR: A Framework for Using Deep Learning to Detect Software Vulnerabilities | TDSC 19(4), 2244–2258, 2022 | 10.1109/TDSC.2021.3051525 | Publisher-deposited metadata confirmed; direct Xplore/full-text review pending. Syntax and semantic dependency representation is relevant background; no claim of reproducing its ML framework. |
| Quantitative DevSecOps Metrics for Cloud-Based Web Microservices | Access 12, 160317–160342, 2024 | 10.1109/ACCESS.2024.3486314 | Publisher-deposited metadata and accessible CC-BY text located; supplementary metrics paper with weaker direct workflow-analysis relevance. Detailed extraction pending. |

## Official publication pointers

1. https://ieeexplore.ieee.org/document/10061526/
2. https://ieeexplore.ieee.org/document/11543245/
3. https://ieeexplore.ieee.org/document/11050425/
4. https://ieeexplore.ieee.org/document/11352995/
5. https://ieeexplore.ieee.org/document/7884954/
6. https://ieeexplore.ieee.org/document/9321538/
7. https://ieeexplore.ieee.org/document/10735195/

Do not count conference comparators ARGUS, zizmor or actionlint toward the IEEE
journal minimum. Do not infer author-acknowledged limitations from an abstract or
from features absent in a paper. Complete page/section evidence, dataset details,
results, limitations and bibliography before claiming the academic survey complete.

## Current implementation link

The immediate data-flow hypothesis is supported most concretely by two reproducible
v1.2.1 advisory misses, not a claim of research novelty. These examples now guide
development and cannot serve as an independent final holdout. See `PROTOCOL.md`
and `TRACEABILITY.md`. Existing frozen annotations remain unchanged.

## Evidence used in the research decision

1. **Pan et al.** The publisher abstract describes mining more than 320,000 repositories and validating five attack-surface case studies. The evidence supports examining boundaries between workflow inputs and execution. It does not establish that the seven channels in ZEROVANT have exhaustive coverage. The author limitations section was unavailable. [IEEE Computer Society](https://www.computer.org/csdl/journal/tq/2024/01/10061526/1Lk419Rz7zi)
2. **Kanemoto et al.** Sections VI, IX and X identify path mismatches in 23.0% of 3,598 SBOM-generating projects, propose checking producer/consumer paths, and acknowledge keyword-search coverage and limited manual validation of classification. The longitudinal sample of 2,239 workflows shows 19.2% regressed, oscillated or abandoned features. These results motivate distinct SBOM posture and history questions. [Open full text](https://www.researchgate.net/publication/405675308_An_Empirical_Study_of_SBOM_Usage_Through_GitHub_Actions)
3. **Bautista Ramos and Yoo.** This systematic review maps 27 recurring vulnerabilities and more than 30 countermeasures across 62 studies. The authors identify limited comparative validation as a constraint on generalization. The implication for this project is to use fixed inputs, externally documented labels and scoped comparisons. [IEEE Xplore](https://ieeexplore.ieee.org/document/11050425/)
4. **Mehedi et al.** The published abstract describes eBPF behavioural features collected from 14,271 packages and reports 96% accuracy. The sub-0.5-second inference time excludes feature extraction. These measurements apply to runtime package analysis and cannot be transferred to static workflow detection. Detailed limitations and future work were inaccessible. [IEEE Xplore](https://ieeexplore.ieee.org/document/11352995/)
5. **Shahin et al.** The review synthesizes 69 papers and 30 approaches with thematic analysis. The published record identifies missing contextual reporting and tools for secure deployment pipelines. It motivates documenting the trigger, trust boundary and evidence behind each finding. [Publisher record](https://ieeexplore.ieee.org/abstract/document/7884954/footnotes) · [Institutional record and full-text listing](https://research.monash.edu/en/publications/continuous-integration-delivery-and-deployment-a-systematic-revie/)
6. **Li et al.** The author manuscript describes syntax candidates augmented with data and control dependencies, with a labeled corpus drawn from NVD and SARD. Evaluation on four C/C++ products reported 15 vulnerabilities absent from NVD. This supports testing whether semantic context helps a separate workflow task. The analogy does not transfer C/C++ labels or model accuracy. The IEEE citation is the journal version in the bibliography. [IEEE record](https://xplorestaging.ieee.org/document/9321538/references) · [Author manuscript](https://arxiv.org/abs/1807.06756)

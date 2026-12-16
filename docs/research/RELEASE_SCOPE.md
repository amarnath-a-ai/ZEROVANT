# ZEROVANT 1.3.0 release candidate 1

Review version: `v1.3.0-rc.1`. Python metadata uses `1.3.0rc1` under Python
version normalization. Scanner reports use `1.3.0-rc.1`. The browser extension
keeps its own v1.2.1 version and its existing public downloads. The versioned
review assets are the research source and Python wheel. No new hosted image is
inferred from this version.

The local branch starts at verified public main and incorporates the two
v1.2.1 production follow-ups and the accepted research source. The latter adds
bounded R004 provenance plus separate opt-in research checks. The existing
Linux OCI candidate is a separate v1.2.1 artifact from commit c6369e6. It contains
the Debian fix and the immutable v1.2.1 Developer Tools links. Keep any
deployment decision tied to that artifact's exact digest and separate approval.

The accepted research evidence is 260 matches, 29 unmatched findings and
zero label misses on the frozen 90 workflows. Precision is 89.97%, labelled
recall 100% and F1 94.72% for that dataset. These figures do not describe
population-level performance. The two known recovered cases are development
evidence. The later unseen cross-step evaluation missed both mechanisms and
remains archived. No follow-up detector or benchmark label change is included.

See [completion report](COMPLETION_REPORT.md), [architecture decision](ARCHITECTURAL_ASSESSMENT.md)
and [manuscript](PAPER.md). Publication, remote integration and deployment
are separate approval decisions.

# Public roadmap

| Track | Current scope |
| --- | --- |
| A Â· Shared scanner | 32 checks, 10 hypothetical chain patterns, redaction and a versioned internal result contract. [Measured results](reports/phase_a_security_engine.md). |
| B Â· Web | Stateless guest reports and exact GitHub source links when repository scans are enabled. |
| C Â· CLI and Action | Standalone installation and CI integration share the Python engine. The release revision still needs hosted verification. |
| D Â· Extension | Chrome and Edge unpacked extension identifies public GitHub targets and opens the public or local scanner. Public repository handoff requires a compatible deployment. |
| E Â· Optional sign-in | Existing providers remain restricted. Core scanning works without a ZEROVANT account. |
| F Â· Release | Reviewed GitHub prerelease with a wheel, extension ZIP and checksums. |

Future work includes deeper taint analysis, transitive Action review and cross-workflow data flow. Hosted authentication, private monitoring, PyPI, Marketplace and browser store distribution have independent verification and approval gates.

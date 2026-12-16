# ZEROVANT extension listing draft

**Title**

ZEROVANT

**Short description**

Open a GitHub Actions workflow audit in the ZEROVANT scanner.

**Listing description**

Open ZEROVANT while viewing a public GitHub repository, its Actions tab, or a supported workflow file. The popup shows the repository and revision that can be read from the URL. Open the scanner and confirm the target before analysis starts. A repository-enabled scanner provides a risk score, finding explanations, suggested fixes and links to the scanned source lines. The online preview currently accepts pasted YAML. Use the local ZEROVANT scanner for repository handoff or the standalone CLI for offline workflow files. The audit checks workflow configuration. It does not run repository code or establish that an attack occurred.

**Permission justification**

`activeTab` lets the popup read the active tab URL when invoked. The extension requests no general host access and has no background scanning. It reads no cookies, credentials, browser history or page contents. The user chooses where to open the target. A supported repository URL, revision and optional workflow filename are placed in a fragment, which the guest page uses to prefill the form. The user must then submit the form. The repository scan is limited to anonymously accessible GitHub content. [User guide](BROWSER_EXTENSION.md)

**Support and privacy**

Use the repository installation guide and [GitHub issues](https://github.com/amarnath-a-ai/ZEROVANT/issues) for ordinary support. Use the [security policy](../SECURITY.md) for vulnerability disclosures. The public preview does not retain guest scans. Before a submission, ensure the public privacy URL covers extension handoff, browser permissions, scanner processing and the current availability of repository mode. [Website privacy draft](PRIVACY_AND_DATA_RETENTION.md)

## Edge Add-ons review checklist

- Owner approves registration, enters verification details directly in Partner Center, and accepts the developer agreement. Microsoft lists a Microsoft account as primary owner, a country or region, account type, publisher display name, contact details and enrollment verification. Edge extension registration has no fee according to Microsoft. [Registration requirements](https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/create-dev-account)
- Use the 128 × 128 manifest image as the listing-logo minimum. Capture sanitized screenshots at 1280 × 800 or 640 × 480 showing only the verified journey. Use the approved ZIP with `manifest.json` at its root, a verified checksum and privacy/support URLs matching the listing. Run branded Edge and Chrome installation smoke checks before submitting. [Submission requirements](https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/publish-extension)
- Publish the Edge listing link on the website only after Microsoft has approved it and the public URL is independently verified. Registration and submission have not occurred.

## Other distribution channels

- Chrome Web Store requires a developer registration fee for new developer accounts. Keep manual installation as the Chrome option unless the owner authorizes a previously eligible account at zero incremental expenditure. [Chrome developer registration](https://developer.chrome.com/docs/webstore/register)
- PyPI is optional. A project-scoped Trusted Publisher can exchange a GitHub Actions OIDC identity for a short-lived publishing token. Confirm package name availability and obtain owner approval for account and publisher configuration before taking action. [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/using-a-publisher/)
- GitHub Marketplace is optional. The existing public repository has a root Action metadata file and can continue to serve pinned consumers directly. Confirm the listing name and remaining Marketplace metadata requirements before requesting approval. [Marketplace requirements](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace)

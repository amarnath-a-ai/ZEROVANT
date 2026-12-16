# ZEROVANT for Chrome and Microsoft Edge

The published 1.2.0 Manifest V3 extension scans public GitHub Actions workflows inside its popup through the hosted public scanner. The earlier 1.1.0 ZIP only opens the guest scanner. The 1.2.0 popup was verified in Chrome on one pinned workflow and in Edge on the pinned public repository.

## Install and run

1. Unzip the appropriate extension archive or use the checkout's `extension/` directory. In [Chrome](https://developer.chrome.com/docs/extensions/get-started/tutorial/hello-world#load-an-unpacked-extension), open `chrome://extensions`. In [Edge](https://learn.microsoft.com/en-us/microsoft-edge/extensions/getting-started/extension-sideloading), open `edge://extensions`. Use Developer mode and Load unpacked to select the directory containing `manifest.json`.
2. Open a public GitHub repository, Actions tab or workflow YAML file and select ZEROVANT in the browser toolbar. The popup reads the current URL and shows the detected repository, explicit ref and workflow where available.
3. Choose **Scan current workflow** (when a filename is present) or **Scan repository**. On first use, grant optional access to the single ZEROVANT HTTPS host if you want the popup to call it. Opening the popup alone sends no scan.
4. Review the risk score, severity distribution and expandable findings, including pinned source lines and brief remediation. The view shows up to 40 findings. **Open full report scanner** prefills a fresh dashboard scan at the reviewed commit. It uses the same public allowance. Closing the popup clears its result.
5. If the hosted scanner is unavailable or its quota is exhausted, use **Open local repository scan** or the [offline CLI](../README.md#install-the-standalone-cli). The web fallback retains its explicit confirmation.

The popup reads no cookies, GitHub credentials, history or page contents and runs no background scans. It uses `activeTab` and optional access to a single HTTPS host. Its POST submits a normalized repository/ref and optional workflow filename without browser credentials. The opt-in public endpoint rejects ambient cookies and Authorization headers and carries no session authority. Web guest origin checks are unchanged. The shared repository request limits and scan concurrency apply across both interfaces, and neither surface persists guest reports.

## Package and verify

```powershell
python extension/build_zip.py --output dist
Get-FileHash dist/zerovant-extension-1.2.0.zip -Algorithm SHA256
node --test tests/extension.test.mjs
```

Compare the hash with the supplied `.zip.sha256` file before extracting. The archive contains only the allowlisted popup assets and MIT license. Attach the ZIP and checksum to an approved GitHub release. Store distribution is optional. Microsoft documents free Edge developer registration through Partner Center using a Microsoft account. Registration, publisher details, policy review and submission still apply. [Microsoft registration requirements](https://learn.microsoft.com/en-us/microsoft-edge/extensions-chromium/publish/create-dev-account) · [Microsoft submission guide](https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/publish-extension)

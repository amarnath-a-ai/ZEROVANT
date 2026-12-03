# ZEROVANT for Chrome and Microsoft Edge

The Manifest V3 popup identifies a repository, Actions tab, or workflow YAML page on github.com. It displays the repository and, where the URL identifies one, a commit or ref and selected workflow. Select **Open public scanner** or **Open local repository scan** to pass the repository and ref to the selected guest page. Public repository functionality requires a reviewed website deployment. Confirm **Scan repository** in the scanner. The confirmation keeps navigation and scanning separate, so a crafted link cannot submit a scan.

The existing Python engine supplies risk, finding severity, suggested remediation, hypothetical attack paths and JSON export. Findings link to exact source lines at the scanned commit. The popup passes no page content. The rollout build also prefills the selected workflow filename when opened from a supported workflow page. Review the filename before confirming. Clear it to scan every workflow at that revision. The published v1.1.0 ZIP hands off the revision and scans the repository. To scan one local YAML file offline, use the CLI.

## Install and run

1. From a Phase D checkout, start the [local guest scanner](LOCAL_PLATFORM.md) at `https://localhost:5086/guest`. The public preview is YAML-only and does not provide the extension's repository scan workflow.
2. Unzip the extension archive or use the checkout's `extension/` directory. In [Chrome](https://developer.chrome.com/docs/extensions/get-started/tutorial/hello-world#load-an-unpacked-extension), open `chrome://extensions`. In [Edge](https://learn.microsoft.com/en-us/microsoft-edge/extensions/getting-started/extension-sideloading), open `edge://extensions`.
3. Turn on **Developer mode**, choose **Load unpacked**, and select the directory containing `manifest.json`.
4. Open a public GitHub workflow or repository and select **ZEROVANT** in the extensions toolbar. If the local tab cannot connect, start the scanner or follow the [standalone CLI guide](../README.md#install-the-standalone-cli).

The popup only requests `activeTab`. It uses that permission to read the current tab URL when invoked. It requests no standing host access, reads no cookies or page contents, stores no browsing history, and schedules no scans. Repository visibility is checked by the scanner's existing anonymous GitHub access. The handoff goes only to loopback HTTPS or the fixed ZEROVANT HTTPS origin. The normalized repository/ref travels in the URL fragment, which is excluded from the initial HTTP request. The guest form requires confirmation and retains the existing origin, rate limits and authorization. Guest reports remain ephemeral.

## Package and verify

```powershell
python extension/build_zip.py --output dist
Get-FileHash dist/zerovant-extension-1.1.1.zip -Algorithm SHA256
node --test tests/extension.test.mjs
```

Compare the hash with the supplied `.zip.sha256` file before extracting. The archive contains only the allowlisted popup assets and MIT license. Attach the ZIP and checksum to an approved GitHub release. Store distribution is optional. Microsoft documents free Edge developer registration through Partner Center using a Microsoft account. Registration, publisher details, policy review and submission still apply. [Microsoft registration requirements](https://learn.microsoft.com/en-us/microsoft-edge/extensions-chromium/publish/create-dev-account) · [Microsoft submission guide](https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/publish-extension)

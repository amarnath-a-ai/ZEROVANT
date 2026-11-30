# GitHub App setup

The integration is optional and requires hosted PostgreSQL with current Alembic migrations. Local verification uses a disposable database and controlled GitHub responses. GitHub accepted registration of the private **ZEROVANT Security** App and installation on `amarnath-a-ai/ZEROVANT` only. Live installation access checks and webhook delivery are pending. Webhook delivery is disabled.

The registered local test callback is `https://localhost:5086/github-app/callback`. The setup URL is `https://localhost:5086/github-app/setup`. The repository is the registered homepage. Only Metadata Read and Contents Read were granted. See [project progress](../PROJECT_PROGRESS.md) for signing-key retrieval and verification status.

### Retrieve the pilot signing key

1. In Edge, open Downloads with **Ctrl+J** and check for the downloaded **ZEROVANT Security** PEM. If it is missing, go to **GitHub Settings → Developer settings → GitHub Apps → ZEROVANT Security → Key pairs → New key**. Save it directly to a private local folder outside the repository and outside synchronized folders.
2. Import the file from that location into the existing restricted local App-registration directory as `github-app.pem`. On Windows, inherit the protected directory's user-only permissions or verify equivalent explicit permissions on the file. Set `ZEROVANT_GITHUB_APP_KEY_FILE` to that file for the runtime. If setup is being assisted, provide only the path to the downloaded file.
3. Verify App JWT authentication, the selected installation, actual token expiry and grant response, and a pinned workflow scan. Test an unselected repository by requesting scoped authorization and checking GitHub rejects it without retrieving its content. Keep webhook delivery disabled for this verification.

## Registration

After approval, use the existing GitHub account or the authorized organization. Open **Settings → Developer settings → GitHub Apps → New GitHub App**. For a test pilot, choose a disposable public and private repository whose owner has granted permission. [Register a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app)

| Field | Value |
| --- | --- |
| Homepage | Canonical ZEROVANT HTTPS origin |
| Callback URL | `<origin>/github-app/callback` |
| Setup URL | `<origin>/github-app/setup` |
| Webhook URL | `<origin>/github-app/webhook` |
| Webhook secret | Generate a random secret in an approved local secret store and enter it in GitHub and the hosted environment |
| User token settings | Enable expiration. Leave request authorization during installation disabled. ZEROVANT explicitly requests it when the owner verifies installations. |
| Installation targets | Use **Only on this account** for the initial single-account pilot. To test installation on another personal account or organization, select **Any account** only after owner approval. Use **Only select repositories** at every installation. |

Enable repository **Metadata: Read** for identity, visibility, and repository discovery. Enable repository **Contents: Read** for default-branch commit resolution and GitHub Actions YAML. Leave organization and account permissions empty. The authenticated user's organization-membership list documents support for GitHub App user tokens without extra permissions. Subscribe to repository events where supported and verify installation and installation-repository events. Leave webhook delivery inactive until the authorized HTTPS ingress is ready. [GitHub App permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app) · [Membership list](https://docs.github.com/en/rest/orgs/members#list-organization-memberships-for-the-authenticated-user) · [Webhook events](https://docs.github.com/en/webhooks/webhook-events-and-payloads)

Future remediation would require separately consented write permissions for repository contents and pull requests, plus workflow-specific permission where GitHub requires it. Keep that capability separate. The Phase 5 App validates its baseline permission set and grants no write access.

## Configure and verify

1. Run `python -m alembic upgrade head` from a separate PostgreSQL migration shell. Start the hosted runtime with only the restricted database role. [Database migration guide](DATABASE_MIGRATION.md)
2. Set the App ID, slug, client ID, client secret, private-key file path, and webhook secret using `ZEROVANT_GITHUB_APP_*` variables in the runtime's approved environment. Store the generated PEM outside the checkout with service-account-only access. Use a restricted secret mount for containers. On Windows, restrict the file ACL to the service account. [.env.example](../.env.example)
3. Sign in to ZEROVANT as a workspace owner. Open **Connect GitHub**, install or manage the selected repositories in GitHub, then click **Verify GitHub installations**. Choose a verified installation and select the repositories to connect.
4. Scan the disposable private repository, confirm the exact stored commit, and verify a second workspace sees neither the repository nor its scan. Remove the repository from the installation and verify both the webhook-driven quarantine and a subsequent manual scan rejection. Verify personal and organization administrator flows, webhook payload shape and delivery, token expiry, and credential rotation using the real App before marking the integration live.
5. To rotate a private key, generate a second key in GitHub, replace the protected file atomically, verify token minting, and revoke the old key. Restart the service to clear discovery tokens immediately. Rotate the client and webhook secrets using the approved settings.

The owner only needs to handle required sign-in, registration consent, or organization approval. After authorization, use browser or API capabilities to set the remaining fields and verify the callbacks. Secrets belong in the provider dashboard or the local secret store. Public hosting remains deferred to Phase 11.

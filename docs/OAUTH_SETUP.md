# Supabase OAuth setup

Local verification uses disposable PostgreSQL, controlled provider responses, and generated signing keys. External account registration and public deployment remain deferred until authorized. Recheck the free plan and account eligibility before activating providers. There is no need to send credentials through chat.

## Provider accounts

Use two separate Supabase Auth projects when offering both buttons. Configure exactly one upstream provider per project. Supabase can link identities by email inside a project. The split and ZEROVANT's provider-subject mapping preserve independent accounts until the user links them explicitly. The Free plan documents a limit of two active projects. Use one of the two projects for the tenant database if the managed database is activated later. [Supabase identity linking](https://supabase.com/docs/guides/auth/auth-identity-linking) · [Supabase pricing](https://supabase.com/pricing)

1. Create a GitHub OAuth App for sign-in. Use the GitHub Supabase project's `https://<github-project-ref>.supabase.co/auth/v1/callback` as its authorization callback. Put its client ID and client secret in that project's GitHub provider settings. Make the app available to the intended testers. Supabase's GitHub provider requests `user:email` by default. ZEROVANT supplies no extra scopes. [GitHub provider setup](https://supabase.com/docs/guides/auth/social-sign-in/auth-github) · [Supabase GitHub provider scopes](https://github.com/supabase/auth/blob/master/internal/api/provider/github.go)
2. In Google Cloud, configure the consent screen and create a Web application OAuth client. Add the intended testers while the client is in testing. Set the Google Supabase project's `https://<google-project-ref>.supabase.co/auth/v1/callback` as the authorized redirect URI. Put the client ID and client secret in that project's Google provider settings. Use the documented identity scopes and the default provider token lifetime. [Google provider setup](https://supabase.com/docs/guides/auth/social-sign-in/auth-google)
3. In each Supabase Auth URL configuration, set the site origin to ZEROVANT's canonical HTTPS origin. Add the exact ZEROVANT callback for that project, `<origin>/auth/callback/github` or `<origin>/auth/callback/google`. Disable the other social provider, manual identity linking, email or phone sign-in, and Supabase anonymous sign-in in each project. Leave social sign-up enabled. Do not use wildcard redirects. [Supabase redirect URLs](https://supabase.com/docs/guides/auth/redirect-urls)
4. Use an asymmetric signing key supported by this application, ES256 or RS256. Confirm the project's `/auth/v1/.well-known/jwks.json` publishes the active key with a key ID. Get the project's **publishable** key. Keep provider secrets inside Supabase. The Flask runtime needs no service-role key, OAuth client secret, or shared JWT signing secret. [Supabase signing keys](https://supabase.com/docs/guides/auth/signing-keys) · [Supabase JWTs](https://supabase.com/docs/guides/auth/jwts)

## Application settings

### Phase 11 GitHub registration

GitHub confirmed creation of the separate **ZEROVANT** OAuth App for sign-in. The repository is its homepage. The only registered callback matches the GitHub project's Supabase Auth callback. Device flow and wildcard matching are off. The existing ZEROVANT Security GitHub App remains the independent repository authorization mechanism.

The owner generates the OAuth client secret directly in GitHub and keeps it in a password manager or saves it directly in Supabase's masked client secret field. Keep Supabase's GitHub provider disabled until the exact approved site URL and callback are in place and the other sign-in methods are disabled in the project. Verify the consent screen requests only read-only email access before authorizing a live sign-in. The application receives the Supabase identity rather than a repository authorization grant.

To manage the registration, use GitHub **Settings → Developer settings → OAuth Apps → ZEROVANT**. The owner can disable the provider in the dedicated Supabase project and revoke the OAuth app's authorization in GitHub. [GitHub OAuth app settings](https://github.com/settings/developers) · [Supabase GitHub sign-in](https://supabase.com/docs/guides/auth/social-sign-in/auth-github)

### Runtime settings

Install `.[postgres]` and use the separate database operator to run `python -m alembic upgrade head`. Follow the [database setup](DATABASE_MIGRATION.md) for roles, TLS, and migrations. Configure the following in the process environment or local secret manager.

| Setting | Expected value |
| --- | --- |
| `ZEROVANT_MODE` | `hosted` |
| `ZEROVANT_HOSTED_STORAGE` | `postgresql` |
| `ZEROVANT_DATABASE_URL` | Restricted PostgreSQL runtime connection |
| `ZEROVANT_PUBLIC_ORIGIN` | Canonical HTTPS origin, no trailing slash |
| `ZEROVANT_HOSTED_AUTH` | `supabase` to require social auth at startup |
| `ZEROVANT_SUPABASE_GITHUB_URL`, `ZEROVANT_SUPABASE_GITHUB_KEY` | GitHub-only project origin at `https://<project-ref>.supabase.co` and its publishable key |
| `ZEROVANT_SUPABASE_GOOGLE_URL`, `ZEROVANT_SUPABASE_GOOGLE_KEY` | Google-only project origin at `https://<project-ref>.supabase.co` and its publishable key |

Leaving both settings for one provider empty hides its button. A partial provider pair or reusing one project for both providers fails startup. Use a locally trusted TLS ingress for local staging. Keep credentials out of the checkout and keep access logs free of callback query strings. When the Auth project also hosts the database, keep the ZEROVANT application and migration schemas outside the browser-facing Data API. See [environment template](../.env.example).

To rerun the local checks, install `requirements-dev.txt` and Playwright Chromium, then run `python -m pytest -q --tb=short -rs`. Set the disposable test database URLs from the [migration guide](DATABASE_MIGRATION.md) to include PostgreSQL verification.

## Live verification after authorization

Use a dedicated test account for each provider to verify the exact redirects, GitHub and Google consent scopes, first sign-in, cancellation, return sign-in, linking an unused identity and rejecting an already-owned identity. Verify logout, a follow-up sign-in, and account deletion on a disposable workspace. Confirm GitHub sign-in leaves private repository reads unavailable. Supabase's social PKCE flow exchanges a short-lived, single-use code. Verify this with the actual provider before release. [Supabase PKCE](https://supabase.com/docs/guides/auth/sessions/pkce-flow)

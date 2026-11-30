"""Server-only Supabase social sign-in using the Auth PKCE endpoints."""

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlencode
from uuid import UUID

import jwt
import requests

from app.ingest.github_client import GitHubClientError, read_bounded_response
from app.storage.postgres_hosted import VerifiedIdentity

PROVIDERS = {"github": "GitHub", "google": "Google"}
PROJECT = re.compile(r"https://[a-z0-9]{20}\.supabase\.co", re.ASCII)
PUBLISHABLE_KEY = re.compile(r"sb_publishable_[A-Za-z0-9_-]{16,200}", re.ASCII)
ALGORITHMS = {"ES256", "RS256"}


class AuthenticationError(Exception):
    """Supabase sign-in could not be completed."""


@dataclass(frozen=True)
class SupabaseProvider:
    name: str
    project: str
    key: str = field(repr=False)

    @property
    def issuer(self):
        return self.project + "/auth/v1"

    def authorization_url(self, callback: str, verifier: str) -> str:
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")
        return self.issuer + "/authorize?" + urlencode({
            "provider": self.name, "redirect_to": callback,
            "code_challenge": challenge, "code_challenge_method": "s256",
        })

    def authenticate(self, code: str, verifier: str) -> tuple[VerifiedIdentity, str]:
        """Verify the project's JWT and bind it to the current provider identity."""
        with requests.Session() as session:
            session.trust_env = False
            session.headers["apikey"] = self.key
            token_data = self._json(session, "POST", "/token?grant_type=pkce",
                                    json={"auth_code": code, "code_verifier": verifier})
            token = token_data.get("access_token")
            if not isinstance(token, str) or not 1 <= len(token) <= 8192:
                raise AuthenticationError("Invalid authentication response.")
            claims = self._verify(session, token)
            user = self._json(session, "GET", "/user", headers={"Authorization": f"Bearer {token}"})
            identity, name = self._verified_identity(claims, user)
            # The app issues its own session and has no use for an upstream refresh token.
            # End the temporary Supabase session once the identity has been retrieved.
            self._end_provider_session(session, token)
            return identity, name

    def _verify(self, session: requests.Session, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
            algorithm, kid = header.get("alg"), header.get("kid")
            if algorithm not in ALGORITHMS or not isinstance(kid, str) or not 1 <= len(kid) <= 128:
                raise ValueError
            keys = self._json(session, "GET", "/.well-known/jwks.json").get("keys")
            if not isinstance(keys, list) or len(keys) > 20:
                raise ValueError
            candidates = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
            if len(candidates) != 1 or candidates[0].get("alg") != algorithm or "d" in candidates[0]:
                raise ValueError
            key = jwt.PyJWK.from_dict(candidates[0], algorithm=algorithm)
            claims = jwt.decode(
                token, key.key, algorithms=[algorithm], issuer=self.issuer, audience="authenticated",
                options={"require": ["iss", "sub", "aud", "exp", "iat"], "strict_aud": True},
            )
            if claims.get("role") != "authenticated" or claims.get("is_anonymous") is True:
                raise ValueError
            if str(UUID(claims["sub"])) != claims["sub"]:
                raise ValueError
            return claims
        except (jwt.PyJWTError, ValueError, TypeError):
            raise AuthenticationError("Invalid authentication token.") from None

    def _verified_identity(self, claims: dict, user: dict) -> tuple[VerifiedIdentity, str]:
        identities = user.get("identities")
        if (user.get("id") != claims["sub"] or user.get("is_anonymous") is True
                or not isinstance(identities, list) or len(identities) != 1):
            raise AuthenticationError("Unexpected sign-in identity.")
        identity = identities[0]
        if not isinstance(identity, dict) or identity.get("provider") != self.name:
            raise AuthenticationError("Unexpected sign-in provider.")
        data = identity.get("identity_data")
        subject = data.get("sub") if isinstance(data, dict) else None
        if not isinstance(subject, str) or not re.fullmatch(r"[0-9]{1,128}", subject, re.ASCII):
            raise AuthenticationError("Invalid provider identity.")
        label = data.get("full_name") or data.get("name") or data.get("user_name")
        name = "".join(c for c in label[:80] if c.isprintable()).strip() if isinstance(label, str) else ""
        return VerifiedIdentity(self.issuer, subject), name or f"{PROVIDERS[self.name]} user"

    def _json(self, session: requests.Session, method: str, path: str, **kwargs) -> dict:
        try:
            with session.request(method, self.issuer + path, allow_redirects=False,
                                 timeout=(3, 5), stream=True, **kwargs) as response:
                if response.status_code != 200:
                    raise AuthenticationError("Authentication provider refused the request.")
                data = json.loads(read_bounded_response(response, limit=64 * 1024))
                if isinstance(data, dict):
                    return data
        except (requests.RequestException, GitHubClientError, ValueError, RecursionError):
            pass
        raise AuthenticationError("Authentication provider is unavailable.") from None

    def _end_provider_session(self, session: requests.Session, token: str):
        try:
            with session.post(self.issuer + "/logout?scope=local", headers={"Authorization": f"Bearer {token}"},
                              allow_redirects=False, stream=True, timeout=(3, 5)):
                pass
        except requests.RequestException:
            # Provider tokens still expire upstream and are never stored in the app.
            pass


def load_providers():
    providers = {}
    for provider in PROVIDERS:
        prefix = "ZEROVANT_SUPABASE_" + provider.upper()
        project = os.environ.get(prefix + "_URL", "")
        key = os.environ.get(prefix + "_KEY", "")
        if not project and not key:
            continue
        if not PROJECT.fullmatch(project) or not PUBLISHABLE_KEY.fullmatch(key):
            raise RuntimeError("Configure a Supabase project URL and publishable key for each enabled provider.")
        providers[provider] = SupabaseProvider(provider, project, key)
    if len({provider.project for provider in providers.values()}) != len(providers):
        raise RuntimeError("GitHub and Google require separate Supabase Auth projects.")
    return providers

"""Verify Supabase claim handling with locally signed JWTs and a mocked provider."""

import time
from uuid import uuid4

import pytest
import requests

jwt = pytest.importorskip("jwt")
ec = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ec")


@pytest.fixture
def broker(monkeypatch):
    from app.integrations.supabase_auth import SupabaseProvider

    provider = SupabaseProvider("github", "https://" + "a" * 20 + ".supabase.co", "test-only-publishable-key")
    private_key = ec.generate_private_key(ec.SECP256R1())
    key = jwt.algorithms.ECAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    key.update(alg="ES256", kid="local-signing-key")
    now = int(time.time())
    subject = str(uuid4())
    claims = {"iss": provider.issuer, "sub": subject, "exp": now + 180, "iat": now - 1,
              "aud": "authenticated", "role": "authenticated", "is_anonymous": False}
    user = {"id": subject, "email": "unused@example.test", "identities": [
        {"provider": "github", "identity_data": {"sub": "12345", "full_name": "Controlled User"}},
    ]}
    state = {"private": private_key, "claims": claims, "key": key, "user": user, "calls": []}

    def response(self, _session, _method, path, **options):
        state["calls"].append((path, options))
        if path.startswith("/token?"):
            return {"access_token": jwt.encode(state["claims"], state["private"], algorithm="ES256",
                                               headers={"kid": "local-signing-key"}),
                    "refresh_token": "unused-local-refresh"}
        if path == "/.well-known/jwks.json":
            return {"keys": [state["key"]]}
        assert path == "/user"
        return state["user"]

    monkeypatch.setattr(SupabaseProvider, "_json", response)
    monkeypatch.setattr(SupabaseProvider, "_end_provider_session",
                        lambda *_args: state["calls"].append(("ended", {})))
    return provider, state


def test_verified_session_uses_provider_subject_and_never_forwards_provider_tokens(broker):
    provider, state = broker
    identity, name = provider.authenticate("valid-local-code", "local-verifier")
    assert identity.issuer == provider.issuer and identity.subject == "12345"
    assert name == "Controlled User"
    assert state["calls"][0] == ("/token?grant_type=pkce",
                                 {"json": {"auth_code": "valid-local-code", "code_verifier": "local-verifier"}})
    assert [path for path, _ in state["calls"]] == [
        "/token?grant_type=pkce", "/.well-known/jwks.json", "/user", "ended",
    ]
    assert "test-only-publishable-key" not in repr(provider)


@pytest.mark.parametrize("result", [
    "signature", "issuer", "audience", "multiple_audiences", "expired", "role", "anonymous", "wrong_provider", "user_mismatch",
    "ambiguous_identity", "missing_key",
])
def test_rejects_invalid_claims_and_mismatched_identities(broker, result):
    from app.integrations.supabase_auth import AuthenticationError

    provider, state = broker
    claims = state["claims"]
    if result == "signature":
        state["private"] = ec.generate_private_key(ec.SECP256R1())
    elif result == "issuer":
        claims["iss"] = "https://other.example.test/auth/v1"
    elif result == "audience":
        claims["aud"] = "anon"
    elif result == "multiple_audiences":
        claims["aud"] = ["authenticated", "other"]
    elif result == "expired":
        claims["exp"] = int(time.time()) - 10
    elif result == "role":
        claims["role"] = "service_role"
    elif result == "anonymous":
        claims["is_anonymous"] = True
    elif result == "wrong_provider":
        state["user"]["identities"][0]["provider"] = "google"
    elif result == "user_mismatch":
        state["user"]["id"] = str(uuid4())
    elif result == "ambiguous_identity":
        state["user"]["identities"] *= 2
    else:
        state["key"]["kid"] = "different-kid"
    with pytest.raises(AuthenticationError):
        provider.authenticate("valid-local-code", "local-verifier")
    assert ("ended", {}) not in state["calls"]


def test_transport_failure_is_generic(monkeypatch):
    from app.integrations.supabase_auth import AuthenticationError, SupabaseProvider

    def failure(*_args, **kwargs):
        assert kwargs["timeout"] == (3, 5)
        assert kwargs["allow_redirects"] is False
        raise requests.Timeout("synthetic sensitive details")

    monkeypatch.setattr(requests.Session, "request", failure)
    provider = SupabaseProvider("google", "https://" + "b" * 20 + ".supabase.co", "test-only-publishable-key")
    with pytest.raises(AuthenticationError, match="unavailable") as error:
        provider.authenticate("valid-local-code", "local-verifier")
    assert "synthetic sensitive details" not in str(error.value)


def test_configuration_requires_separate_projects_and_public_keys(monkeypatch):
    from app.integrations.supabase_auth import load_providers

    for name in ("GITHUB", "GOOGLE"):
        monkeypatch.setenv(f"ZEROVANT_SUPABASE_{name}_URL", "https://" + "a" * 20 + ".supabase.co")
        monkeypatch.setenv(f"ZEROVANT_SUPABASE_{name}_KEY", "sb_publishable_" + "x" * 25)
    with pytest.raises(RuntimeError, match="separate"):
        load_providers()
    monkeypatch.setenv("ZEROVANT_SUPABASE_GOOGLE_URL", "https://outside.invalid")
    with pytest.raises(RuntimeError, match="project URL"):
        load_providers()

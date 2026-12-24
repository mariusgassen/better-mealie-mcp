"""Tests for the HTTP endpoint auth, against a mocked OIDC issuer."""

import asyncio
import base64
import hmac
import json
import time

import httpx
import pytest
from fastmcp import FastMCP
from joserfc import jwt
from joserfc.jwk import ECKey, RSAKey
from starlette.testclient import TestClient

from better_mealie_mcp import auth

ISSUER = "https://idp.test/realm"
AUDIENCE = "mealie-mcp"
BASE_URL = "https://mcp.test"

KEY_A = RSAKey.generate_key(2048, {"kid": "a"})
KEY_B = RSAKey.generate_key(2048, {"kid": "b"})


class Issuer:
    """Serves OIDC discovery and a JWKS that tests can change."""

    def __init__(self, *keys):
        self.jwks = [k.as_dict(private=False) for k in keys]
        self.requests = 0
        self.down = False

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        if self.down:
            return httpx.Response(503)
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={"issuer": ISSUER, "jwks_uri": f"{ISSUER}/jwks"})
        return httpx.Response(200, json={"keys": self.jwks})

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))


@pytest.fixture
def issuer():
    return Issuer(KEY_A)


@pytest.fixture
def clock(monkeypatch):
    """Controls the monotonic clock behind the JWKS cache."""

    class Clock:
        now = 1000.0

        def monotonic(self):
            return self.now

        time = staticmethod(time.time)

    clock = Clock()
    monkeypatch.setattr(auth, "time", clock)
    return clock


def verifier(issuer, **kwargs):
    v = auth.OIDCTokenVerifier(ISSUER, **{"audience": AUDIENCE, **kwargs})
    v._client = issuer.client()
    return v


def claims(**overrides):
    base = {"iss": ISSUER, "aud": AUDIENCE, "sub": "user-1", "exp": int(time.time()) + 300}
    return {k: v for k, v in {**base, **overrides}.items() if v is not None}


def token(key=KEY_A, alg="RS256", kid="a", **overrides):
    header = {"alg": alg, **({"kid": kid} if kid else {})}
    return jwt.encode(header, claims(**overrides), key, algorithms=[alg])


def b64(data):
    data = data.encode() if isinstance(data, str) else data
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def verify(v, *tokens):
    async def run():
        return [await v.verify_token(t) for t in tokens]

    results = asyncio.run(run())
    return results[0] if len(results) == 1 else results


# --- claims ---------------------------------------------------------------


def test_valid_token(issuer):
    exp = int(time.time()) + 300
    result = verify(verifier(issuer), token(exp=exp, scope="openid profile"))
    assert result.subject == "user-1"
    assert result.scopes == ["openid", "profile"]
    assert result.expires_at == exp


@pytest.mark.parametrize(
    "overrides",
    [
        {"exp": 1},
        {"exp": None},
        {"exp": "9999999999"},
        {"exp": True},
        {"nbf": 9999999999},
        {"nbf": "soon"},
        {"iat": 9999999999},
        {"iss": "https://evil.test/realm"},
        {"iss": ISSUER + "/other"},
        {"iss": None},
        {"aud": "other-app"},
        {"aud": ["other-app"]},
        {"aud": AUDIENCE + "-2"},
        {"aud": None},
    ],
    ids=str,
)
def test_bad_claims_are_rejected(issuer, overrides):
    assert verify(verifier(issuer), token(**overrides)) is None


@pytest.mark.parametrize(
    "overrides",
    [{"iss": ISSUER + "/"}, {"aud": ["other-app", AUDIENCE]}, {"nbf": 1, "iat": 1}],
    ids=str,
)
def test_accepted_claim_variants(issuer, overrides):
    assert verify(verifier(issuer), token(**overrides)) is not None


@pytest.mark.parametrize(
    ("overrides", "ok"),
    [
        ({"scope": "openid mealie"}, True),
        ({"scope": ["openid", "mealie"]}, True),
        ({"scp": "openid mealie"}, True),
        ({"scope": "openid"}, False),
        ({"scope": "openid mealie-admin"}, False),
        ({}, False),
    ],
    ids=str,
)
def test_required_scopes(issuer, overrides, ok):
    v = verifier(issuer, required_scopes=["openid", "mealie"])
    assert (verify(v, token(**overrides)) is not None) is ok


# --- signature and algorithms ----------------------------------------------


def test_signature_of_foreign_key_is_rejected(issuer):
    assert verify(verifier(issuer), token(key=KEY_B, kid="a")) is None


def test_tampered_payload_is_rejected(issuer):
    header, _, signature = token().split(".")
    forged = f"{header}.{b64(json.dumps(claims(sub='admin')))}.{signature}"
    assert verify(verifier(issuer), forged) is None


def test_alg_none_is_rejected(issuer):
    unsigned = f"{b64(json.dumps({'alg': 'none', 'kid': 'a'}))}.{b64(json.dumps(claims()))}."
    assert verify(verifier(issuer), unsigned) is None


def test_hs256_with_public_key_as_secret_is_rejected(issuer):
    signed = f"{b64(json.dumps({'alg': 'HS256', 'kid': 'a'}))}.{b64(json.dumps(claims()))}"
    mac = hmac.digest(KEY_A.as_pem(private=False), signed.encode(), "sha256")
    assert verify(verifier(issuer), f"{signed}.{b64(mac)}") is None


@pytest.mark.parametrize("alg", ["RS512", "PS256"])
def test_other_rsa_algorithms_are_rejected(issuer, alg):
    assert verify(verifier(issuer), token(alg=alg)) is None


def test_non_rsa_and_encryption_keys_are_ignored():
    ec = ECKey.generate_key("P-256", {"kid": "ec"})
    enc = RSAKey.generate_key(2048, {"kid": "enc"})
    issuer = Issuer(ec, enc, KEY_A)
    issuer.jwks[1]["use"] = "enc"
    v = verifier(issuer)
    good, encrypted, elliptic = verify(
        v, token(), token(key=enc, kid="enc"), token(key=ec, kid="ec", alg="ES256")
    )
    assert good is not None
    assert encrypted is None
    assert elliptic is None


# --- JWKS cache and rotation -------------------------------------------------


def test_keys_are_cached(issuer, clock):
    v = verifier(issuer)
    assert all(verify(v, token(), token(), token()))
    assert issuer.requests == 2  # discovery + JWKS


def test_rotation_new_key_is_picked_up_and_old_one_dropped(issuer, clock):
    v = verifier(issuer)
    assert verify(v, token()) is not None
    issuer.jwks = [KEY_B.as_dict(private=False)]
    clock.now += v.REFRESH_COOLDOWN  # well within CACHE_TTL
    new, old = verify(v, token(key=KEY_B, kid="b"), token())
    assert new is not None
    assert old is None


def test_withdrawn_key_is_rejected_after_ttl(issuer, clock):
    v = verifier(issuer)
    assert verify(v, token()) is not None
    issuer.jwks = [KEY_B.as_dict(private=False)]
    clock.now += v.CACHE_TTL + 1
    assert verify(v, token()) is None


def test_bad_tokens_cannot_flood_the_issuer(issuer, clock):
    v = verifier(issuer)
    assert verify(v, token()) is not None
    clock.now += v.REFRESH_COOLDOWN
    bad = ["garbage", token(key=KEY_B, kid="a")]
    bad += [token(key=KEY_B, kid=f"random-{i}") for i in range(20)]
    assert not any(verify(v, *bad))
    assert issuer.requests == 4  # initial load + a single refresh


def test_issuer_outage(issuer, clock):
    v = verifier(issuer)
    issuer.down = True
    assert verify(v, token(), token()) == [None, None]
    assert issuer.requests == 1  # the cooldown also covers failed attempts

    issuer.down = False
    clock.now += v.REFRESH_COOLDOWN
    assert verify(v, token()) is not None

    issuer.down = True
    clock.now += v.CACHE_TTL + 1
    assert verify(v, token()) is not None  # known keys bridge a short outage
    clock.now += v.MAX_STALE
    assert verify(v, token()) is None


# --- configuration -------------------------------------------------------------

OIDC_ENV = {
    "MCP_PUBLIC_BASE_URL": BASE_URL,
    "MCP_AUTH_ISSUER": ISSUER,
    "MCP_AUTH_AUDIENCE": AUDIENCE,
}


@pytest.fixture
def build(monkeypatch):
    def build(**env):
        for name in (
            "MCP_AUTH_MODE", "MCP_AUTH_TOKEN", "MCP_AUTH_SCOPES",
            "MCP_AUTH_DISCOVERY_URL", *OIDC_ENV,
        ):
            monkeypatch.delenv(name, raising=False)
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        return auth.build_auth()

    return build


@pytest.mark.parametrize(
    "env", [{}, {"MCP_AUTH_MODE": ""}, {"MCP_AUTH_MODE": "none", "MCP_AUTH_TOKEN": "k"}], ids=str
)
def test_open_endpoint(build, env):
    assert build(**env) is None


@pytest.mark.parametrize("mode", [{}, {"MCP_AUTH_MODE": ""}, {"MCP_AUTH_MODE": " Key "}], ids=str)
def test_token_without_mode_enables_key_auth(build, mode):
    assert isinstance(build(MCP_AUTH_TOKEN="k", **mode), auth.BearerTokenAuth)


@pytest.mark.parametrize("mode", ["oidc", "authentik"])
def test_oidc_mode_and_its_former_name(build, mode):
    provider = build(MCP_AUTH_MODE=mode, MCP_AUTH_SCOPES="openid, mealie profile", **OIDC_ENV)
    assert isinstance(provider, auth.RemoteAuthProvider)
    assert provider.required_scopes == ["openid", "mealie", "profile"]


@pytest.mark.parametrize(
    ("mode", "missing"),
    [("key", "MCP_AUTH_TOKEN"), ("both", "MCP_AUTH_TOKEN")]
    + [(mode, name) for mode in ("oidc", "both") for name in OIDC_ENV],
)
@pytest.mark.parametrize("blank", [False, True])
def test_missing_setting_aborts_startup(build, mode, missing, blank):
    env = {"MCP_AUTH_TOKEN": "k", **OIDC_ENV, "MCP_AUTH_MODE": mode}
    if blank:
        env[missing] = " "
    else:
        del env[missing]
    with pytest.raises(SystemExit, match=missing):
        build(**env)


def test_unknown_mode_aborts_startup(build):
    with pytest.raises(SystemExit, match="Invalid MCP_AUTH_MODE"):
        build(MCP_AUTH_MODE="odic", MCP_AUTH_TOKEN="k")


# --- end to end over HTTP ------------------------------------------------------


def post(client, authorization=None):
    headers = {"Accept": "application/json, text/event-stream"}
    if authorization is not None:
        headers["Authorization"] = authorization
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"},
        },
    }
    return client.post("/mcp", json=body, headers=headers)


def http_client(provider):
    return TestClient(FastMCP("test", auth=provider).http_app(), base_url=BASE_URL)


def test_http_key_mode(build):
    with http_client(build(MCP_AUTH_TOKEN="secret")) as client:
        assert post(client).status_code == 401
        assert post(client, "Bearer wrong").status_code == 401
        assert post(client, "Bearer s\u00e9cret".encode("latin-1")).status_code == 401
        assert post(client, "Bearer secret").status_code == 200


@pytest.mark.parametrize("mode", ["oidc", "both"])
def test_http_oidc_modes(build, issuer, mode):
    provider = build(
        MCP_AUTH_MODE=mode, MCP_AUTH_TOKEN="secret", MCP_AUTH_SCOPES="mealie", **OIDC_ENV
    )
    remote = provider.server if mode == "both" else provider
    remote.token_verifier._client = issuer.client()
    with http_client(provider) as client:
        denied = post(client)
        assert denied.status_code == 401
        metadata_url = f"{BASE_URL}/.well-known/oauth-protected-resource/mcp"
        assert metadata_url in denied.headers["www-authenticate"]
        metadata = client.get(metadata_url).json()
        assert metadata["resource"] == f"{BASE_URL}/mcp"
        assert metadata["authorization_servers"] == [ISSUER]

        assert post(client, f"Bearer {token(scope='mealie')}").status_code == 200
        assert post(client, f"Bearer {token(scope='openid')}").status_code == 401
        assert post(client, f"Bearer {token(scope='mealie', exp=1)}").status_code == 401
        assert post(client, "Bearer garbage").status_code == 401
        # The API key works in "both" only.
        assert post(client, "Bearer secret").status_code == (200 if mode == "both" else 401)

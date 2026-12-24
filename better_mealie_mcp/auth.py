"""Authentication for the MCP HTTP endpoint.

Turns FastMCP's ``auth=`` hook into a small resource server so that, when the
server runs over HTTP, every request to /mcp must authenticate. The
mechanisms are:

- ``key``    — a single pre-shared API key sent as ``Authorization: Bearer <key>``
- ``oidc``   — validate tokens issued by an external OIDC / OAuth 2.0
  authorization server (Authentik, Keycloak, Entra ID, Google, …), so /mcp
  accepts only tokens that server actually issued to your users. Full
  RFC 9728 protected-resource metadata routes, no auto-approval.
- ``both``   — accept an OIDC token *or* the pre-shared API key (per-user
  logins for interactive clients, the key for scripts/services)

The built-in OAuth 2.1 server is intentionally gone: FastMCP's in-memory
provider auto-approves every authorization request, so it imposed no access
control. Spec-aware clients reach a real identity provider via the RFC 9728
metadata routes ("oidc").
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import time
from typing import Any

import httpx
from fastmcp.server.auth import (
    AccessToken,
    AuthProvider,
    MultiAuth,
    RemoteAuthProvider,
    TokenVerifier,
)
from joserfc import jwt
from joserfc.errors import InvalidKeyIdError
from joserfc.jwk import KeySet, RSAKey

logger = logging.getLogger(__name__)

# Fixed allow-list: never derived from the token header, so neither "none" nor
# an HS256 token signed with the public key can pass.
ALGORITHMS = ["RS256"]


class BearerTokenAuth(AuthProvider):
    """Require a single pre-shared bearer token (API key) on every request.

    The token is compared in constant time to avoid leaking it via timing.

    Setting ``base_url`` / ``resource_base_url`` is optional; omitted here so
    the provider only enforces the token and exposes no metadata routes.
    """

    def __init__(self, token: str) -> None:
        super().__init__()
        self.token = token

    async def verify_token(self, token: str) -> AccessToken | None:
        if not secrets.compare_digest(token.encode(), self.token.encode()):
            return None
        return AccessToken(
            token=token,
            client_id="mcp-client",
            subject="mcp-client",
            scopes=[],
        )


class OIDCTokenVerifier(TokenVerifier):
    """Validate access tokens issued by an external OIDC / OAuth 2.0 server.

    Fetches the issuer's OIDC discovery document to locate its JWKS, then
    validates the signature (RS256) plus ``exp`` / ``nbf`` / ``iat`` / ``iss`` /
    ``aud`` / scopes of every access token — the server accepts **only** tokens
    the issuer actually issued for this server, so access is tied to that
    identity provider's users, not anyone who can reach the endpoint.

    Keys are cached with a short TTL and refreshed automatically on an unknown
    ``kid`` (key rotation). No network I/O happens until the first request is
    verified, so the server starts even while the issuer is briefly unreachable
    — requests just get 401 until the issuer can be contacted.
    """

    CACHE_TTL = 300.0  # seconds between OIDC discovery / JWKS refreshes
    REFRESH_COOLDOWN = 10.0  # minimum seconds between two refresh attempts
    MAX_STALE = 3600.0  # how long known keys outlive an unreachable issuer
    CLOCK_SKEW = 15  # tolerated seconds for `nbf` / `iat` in the future

    def __init__(
        self,
        issuer: str,
        audience: str,
        discovery_url: str | None = None,
        required_scopes: list[str] | None = None,
    ) -> None:
        super().__init__(required_scopes=required_scopes)
        self.issuer = issuer.rstrip("/")
        self.discovery_url = discovery_url or (
            f"{self.issuer}/.well-known/openid-configuration"
        )
        self.audience = audience
        self.required_scopes = required_scopes or []
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(10.0))
        self._keyset: KeySet | None = None
        self._fetched_at: float | None = None
        self._attempted_at: float | None = None
        self._lock = asyncio.Lock()

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            return await self._verify(token)
        except Exception as exc:  # noqa: BLE001 - any failure means "not authenticated"
            # The exception type only: messages may quote parts of the token.
            logger.debug("OIDC token rejected: %s", type(exc).__name__)
            return None

    async def _verify(self, token: str) -> AccessToken | None:
        await self._load_keys()
        if self._keyset is None:
            return None
        try:
            decoded = jwt.decode(token, self._keyset, algorithms=ALGORITHMS)
        except InvalidKeyIdError:
            # Unknown `kid` — likely key rotation behind the TTL. Refresh and
            # retry once. Any other failure (garbage, bad signature, wrong
            # algorithm) is final and must not cause traffic to the issuer.
            await self._load_keys(force=True)
            if self._keyset is None:
                return None
            decoded = jwt.decode(token, self._keyset, algorithms=ALGORITHMS)

        now = time.time()
        payload = dict(decoded.claims)
        # `exp` is mandatory: a token without one would be valid forever.
        exp = payload.get("exp")
        if not _is_number(exp) or not exp > now:
            return None
        for claim in ("nbf", "iat"):
            value = payload.get(claim)
            if value is not None and not (
                _is_number(value) and value <= now + self.CLOCK_SKEW
            ):
                return None
        if str(payload.get("iss", "")).rstrip("/") != self.issuer:
            return None
        aud = payload.get("aud")
        if self.audience not in ([aud] if isinstance(aud, str) else aud or []):
            return None
        scopes = _token_scopes(payload)
        if not set(self.required_scopes) <= set(scopes):
            return None

        return AccessToken(
            token=token,
            client_id=str(aud) if isinstance(aud, str) else "",
            subject=str(payload.get("sub", "")),
            scopes=scopes,
            expires_at=int(exp),
            claims=payload,
        )

    async def _load_keys(self, force: bool = False) -> None:
        """Refresh the JWKS when it is due, or on ``force`` (unknown ``kid``).

        Attempts are at least ``REFRESH_COOLDOWN`` apart, successful or not, so
        unauthenticated requests cannot be used to flood the issuer. If a
        refresh fails, known keys stay usable for up to ``MAX_STALE``.
        """
        async with self._lock:
            now = time.monotonic()
            age = None if self._fetched_at is None else now - self._fetched_at
            if not force and age is not None and age <= self.CACHE_TTL:
                return
            if (
                self._attempted_at is None
                or now - self._attempted_at >= self.REFRESH_COOLDOWN
            ):
                self._attempted_at = now
                try:
                    await self._fetch_jwks()
                    return
                except Exception as exc:  # noqa: BLE001 - issuer down or misconfigured
                    logger.warning(
                        "Could not refresh OIDC signing keys via %s: %s",
                        self.discovery_url,
                        type(exc).__name__,
                    )
            if age is not None and age > self.MAX_STALE:
                self._keyset = None

    async def _fetch_jwks(self) -> None:
        doc = (await self._client.get(self.discovery_url)).raise_for_status().json()
        jwks = (await self._client.get(doc["jwks_uri"])).raise_for_status().json()
        keys: list[RSAKey] = []
        for jwk in jwks["keys"]:
            if jwk.get("use", "sig") != "sig":
                continue  # encryption keys must not verify signatures
            try:
                keys.append(RSAKey.import_key(jwk))
            except Exception as exc:  # noqa: BLE001 - keep what we can import
                logger.debug("Skipping unusable JWKS entry: %s", type(exc).__name__)
        if not keys:
            logger.warning("%s lists no usable RSA signing key", doc["jwks_uri"])
        self._keyset = KeySet(keys) if keys else None
        self._fetched_at = time.monotonic()


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _token_scopes(payload: dict[str, Any]) -> list[str]:
    """Scopes from ``scope`` (RFC 9068) or ``scp`` (Entra ID), string or list."""
    raw = payload.get("scope") or payload.get("scp") or []
    return raw.split() if isinstance(raw, str) else [str(s) for s in raw]


def _require(name: str, mode: str) -> str:
    """Read a variable the selected mode cannot work without, or exit."""
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"MCP_AUTH_MODE={mode!r} requires {name}.")
    return value


def _oidc_provider(mode: str) -> AuthProvider:
    """Build an OIDC-backed resource server (RFC 9728).

    The server validates tokens issued by an external OIDC / OAuth 2.0 issuer
    and advertises protected-resource metadata pointing at it, so spec-aware
    MCP clients discover the issuer from ``/.well-known/oauth-protected-resource``
    and run the real login there — no auto-approval.

    Env: ``MCP_AUTH_ISSUER`` and ``MCP_AUTH_AUDIENCE`` (required),
    ``MCP_AUTH_SCOPES`` and ``MCP_AUTH_DISCOVERY_URL`` (optional).
    """
    public_url = _require("MCP_PUBLIC_BASE_URL", mode)
    issuer = _require("MCP_AUTH_ISSUER", mode)
    # Without it, a token the issuer minted for any *other* application would
    # be accepted here; the MCP spec requires servers to validate the audience.
    audience = _require("MCP_AUTH_AUDIENCE", mode)
    scopes = os.environ.get("MCP_AUTH_SCOPES", "").replace(",", " ").split()
    return RemoteAuthProvider(
        token_verifier=OIDCTokenVerifier(
            issuer=issuer,
            discovery_url=os.environ.get("MCP_AUTH_DISCOVERY_URL") or None,
            audience=audience,
            required_scopes=scopes or None,
        ),
        authorization_servers=[issuer],
        base_url=public_url.rstrip("/"),
    )


def build_auth() -> AuthProvider | None:
    """Build the HTTP auth provider from the environment.

    ``MCP_AUTH_MODE`` selects the mechanism (default: ``key`` if
    ``MCP_AUTH_TOKEN`` is set, else ``none``):

    - ``none``  — no auth; open endpoint for trusted/local setups
    - ``key``   — require ``MCP_AUTH_TOKEN`` as ``Authorization: Bearer <token>``
    - ``oidc``  — validate OIDC access tokens issued by an external OIDC /
      OAuth 2.0 server (per-user access; no auto-approval)
    - ``both``  — accept an OIDC token *or* ``MCP_AUTH_TOKEN``

    ``oidc`` / ``both`` need ``MCP_PUBLIC_BASE_URL`` so discovery metadata
    resolves correctly, ``MCP_AUTH_ISSUER`` and ``MCP_AUTH_AUDIENCE``;
    ``key`` / ``both`` need ``MCP_AUTH_TOKEN``. Missing or invalid settings
    abort startup — the endpoint never falls back to being open.
    """
    mode = os.environ.get("MCP_AUTH_MODE", "").strip().lower()
    if not mode:
        # A configured key without a mode must protect the endpoint, not be
        # silently ignored.
        mode = "key" if os.environ.get("MCP_AUTH_TOKEN", "").strip() else "none"
    if mode == "authentik":  # name of the "oidc" mode in earlier releases
        mode = "oidc"

    if mode in ("none", "off"):
        return None
    if mode == "key":
        return BearerTokenAuth(_require("MCP_AUTH_TOKEN", mode))
    if mode == "oidc":
        return _oidc_provider(mode)
    if mode == "both":
        # The OIDC verifier still enforces scopes on real tokens; the API key
        # is exempt from the scope gate, so the outer middleware gets none.
        return MultiAuth(
            server=_oidc_provider(mode),
            verifiers=[BearerTokenAuth(_require("MCP_AUTH_TOKEN", mode))],
            required_scopes=[],
        )
    raise SystemExit(
        f"Invalid MCP_AUTH_MODE={mode!r}. "
        "Use 'none', 'key', 'both' or 'oidc'."
    )

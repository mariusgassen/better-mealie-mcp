"""Better Mealie MCP server — exposes EVERY Mealie API endpoint as an MCP tool.

Auto-generated from Mealie's OpenAPI spec via FastMCP. No endpoint excluded.

Auth (env):
  MEALIE_BASE_URL   base URL of Mealie instance (default http://localhost:9925)
  MEALIE_API_TOKEN  long-lived API token (preferred)  -- OR --
  MEALIE_USERNAME + MEALIE_PASSWORD  credentials to fetch a token at startup

Optional knobs:
  MEALIE_TIMEOUT      per-request timeout, seconds (default 60)
  MEALIE_VERIFY_SSL   verify TLS cert; "false" to accept self-signed (default true)
  MCP_SERVER_NAME     MCP server name advertised to clients (default "Better Mealie MCP")
  MCP_HEALTH_TIMEOUT  timeout for the Mealie probe behind GET /health, seconds
                      (default 5)
  MCP_HOST            bind address in --http mode (default 127.0.0.1; the Docker
                      image sets 0.0.0.0)
  MCP_AUTH_MODE       HTTP auth: "none" | "key" | "oidc" | "both" (= OIDC token
                      or API key); default "key" if MCP_AUTH_TOKEN is set,
                      else "none"
  MCP_AUTH_TOKEN      API key required in "key"/"both" modes as
                      "Authorization: Bearer <token>" on every HTTP request to
                      /mcp (no effect in stdio mode)
  MCP_PUBLIC_BASE_URL public HTTPS URL needed by "oidc"/"both" modes so
                      discovery metadata resolves correctly
  MCP_AUTH_ISSUER     OIDC issuer URL of your identity provider (Authentik,
                      Keycloak, …) — required for "oidc" and "both"
  MCP_AUTH_AUDIENCE   token "aud" to require — required for "oidc" and "both";
                      optional: MCP_AUTH_SCOPES / MCP_AUTH_DISCOVERY_URL

Run:
  uv run better-mealie-mcp              # stdio, from a source checkout
  uv run better-mealie-mcp --http 8000  # streamable-http on port 8000
                                        # (health check: GET /health)
  docker run -i --rm ghcr.io/djwmarcx/better-mealie-mcp   # stdio, from GHCR
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv
from fastmcp import FastMCP
from fastmcp.server.providers.openapi import MCPType, RouteMap
from starlette.requests import Request
from starlette.responses import JSONResponse

from .auth import build_auth
from .naming import build_names, normalize, slim

load_dotenv()  # pick up a local .env if present

BASE_URL = os.environ.get("MEALIE_BASE_URL", "http://localhost:9925").rstrip("/")
API_TOKEN = os.environ.get("MEALIE_API_TOKEN")
USERNAME = os.environ.get("MEALIE_USERNAME")
PASSWORD = os.environ.get("MEALIE_PASSWORD")
TIMEOUT = float(os.environ.get("MEALIE_TIMEOUT", "60"))
VERIFY_SSL = os.environ.get("MEALIE_VERIFY_SSL", "true").lower() not in ("false", "0", "no")
SERVER_NAME = os.environ.get("MCP_SERVER_NAME", "Better Mealie MCP")
# HTTP auth (--http mode only): selected by MCP_AUTH_MODE via .auth.build_auth().
# "none" keeps the endpoint open for local/trusted setups; see .auth for
# the "key" (API key), "oidc" (external OIDC issuer) and "both" (oidc OR key)
# modes. The built-in OAuth server was removed — it auto-approved.
# Optional tool filtering by Mealie API group (the first path segment, e.g.
# "recipes", "households", "admin"). Fewer tools = leaner context / fits clients
# that cap tool counts. INCLUDE wins if both are set; unset = every endpoint.
INCLUDE_TAGS = [t.strip() for t in os.environ.get("MEALIE_INCLUDE_TAGS", "").split(",") if t.strip()]
EXCLUDE_TAGS = [t.strip() for t in os.environ.get("MEALIE_EXCLUDE_TAGS", "").split(",") if t.strip()]
# Trim schema noise (redundant `title`, echoed `default`) to shrink idle
# context — on by default, no loss of callable capability. "aggressive" also
# collapses nullable anyOf (drops the explicit null-allowed signal); opt-in.
SLIM = os.environ.get("MEALIE_SLIM_SCHEMAS", "true").lower() not in ("false", "0", "no")
SLIM_AGGRESSIVE = os.environ.get("MEALIE_SLIM_AGGRESSIVE", "false").lower() in ("true", "1", "yes")
# Emit per-tool output (response) schemas. These are the single biggest chunk
# of idle context; off by default, opt back in for structured-output clients.
VALIDATE_OUTPUT = os.environ.get("MEALIE_VALIDATE_OUTPUT", "false").lower() in ("true", "1", "yes")


def _route_maps() -> list[RouteMap]:
    """Map Mealie groups to include/exclude per the env config.

    Route maps are evaluated in order (first match wins), so listed groups get
    their rule and a catch-all closes it out.
    """
    grp = lambda g: rf"^/api/{re.escape(g)}(/|$)"  # noqa: E731
    if INCLUDE_TAGS:
        return [RouteMap(pattern=grp(g), mcp_type=MCPType.TOOL) for g in INCLUDE_TAGS] + [
            RouteMap(pattern=r".*", mcp_type=MCPType.EXCLUDE)
        ]
    if EXCLUDE_TAGS:
        return [RouteMap(pattern=grp(g), mcp_type=MCPType.EXCLUDE) for g in EXCLUDE_TAGS] + [
            RouteMap(pattern=r".*", mcp_type=MCPType.TOOL)
        ]
    # Default: EVERY route becomes a callable Tool. No exclusions.
    return [RouteMap(pattern=r".*", mcp_type=MCPType.TOOL)]


def _data_path(name: str) -> Path:
    """Locate a data file both installed and in a source checkout.

    In a built wheel the spec files are packaged next to this module
    (force-included by hatch); in the repo they live at the project root,
    one level up.
    """
    here = Path(__file__).parent
    candidate = here / name
    return candidate if candidate.exists() else here.parent / name


SPEC_PATH = _data_path("openapi.json")
VERSION_PATH = _data_path("MEALIE_VERSION")

# The Mealie release this vendored spec was generated from (e.g. "v3.20.1").
# The MCP server advertises the same version, so `MCP version == Mealie version`.
MEALIE_VERSION = (
    VERSION_PATH.read_text().strip() if VERSION_PATH.exists() else "unknown"
)


# Content types a tool can hand back as text; everything else (recipe images, exports, ...) is
# binary and would fail to decode as UTF-8.
_TEXTUAL = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded")


class _BinaryAsJSON(httpx.AsyncBaseTransport):
    """Hands binary responses to the tools as JSON: {"contentType": ..., "base64": ...}.

    Tools decode every response as JSON or text, so an image endpoint such as
    /api/media/recipes/{id}/images/{file} otherwise fails with a UnicodeDecodeError.
    """

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self._inner.handle_async_request(request)
        content_type = response.headers.get("content-type", "").split(";")[0].strip().lower()
        if not (200 <= response.status_code < 300) or not content_type or any(t in content_type for t in _TEXTUAL):
            return response
        body = await response.aread()
        await response.aclose()
        payload = json.dumps({"contentType": content_type, "base64": base64.b64encode(body).decode("ascii")})
        headers = {k: v for k, v in response.headers.items() if k.lower() not in ("content-type", "content-length", "content-encoding")}
        headers["content-type"] = "application/json"
        return httpx.Response(response.status_code, headers=headers, content=payload.encode(), request=request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def _get_token() -> str:
    """Return a bearer token: use API token if given, else login."""
    if API_TOKEN:
        return API_TOKEN
    if USERNAME and PASSWORD:
        resp = httpx.post(
            f"{BASE_URL}/api/auth/token",
            data={"username": USERNAME, "password": PASSWORD},
            timeout=TIMEOUT,
            verify=VERIFY_SSL,
        )
        resp.raise_for_status()
        return resp.json()["access_token"]
    sys.exit(
        "No credentials. Set MEALIE_API_TOKEN, or MEALIE_USERNAME + MEALIE_PASSWORD."
    )


def build_server() -> FastMCP:
    spec = normalize(json.loads(SPEC_PATH.read_text()))
    if SLIM:
        # Only the schema subtrees — never the top-level `info` (its `title` is
        # a required OpenAPI field) or other doc metadata.
        slim(spec.get("components", {}), aggressive=SLIM_AGGRESSIVE)
        slim(spec.get("paths", {}), aggressive=SLIM_AGGRESSIVE)
    token = _get_token()

    client = httpx.AsyncClient(
        base_url=BASE_URL,
        headers={"Authorization": f"Bearer {token}"},
        timeout=TIMEOUT,
        transport=_BinaryAsJSON(httpx.AsyncHTTPTransport(verify=VERIFY_SSL)),
    )

    return FastMCP.from_openapi(
        openapi_spec=spec,
        client=client,
        name=SERVER_NAME,
        # Advertise the targeted Mealie version so clients see the mapping
        # (MCP version == Mealie version).
        version=MEALIE_VERSION.lstrip("v"),
        instructions=f"Exposes every endpoint of the Mealie API ({MEALIE_VERSION}) as a tool.",
        route_maps=_route_maps(),
        mcp_names=build_names(spec),
        # Response-shape schemas dwarf everything else in idle context (~2× the
        # input schemas) and the model doesn't need them to make a call — tools
        # still return their JSON, just without client-side output validation.
        # Off by default for a lean context; set MEALIE_VALIDATE_OUTPUT=true to
        # restore structured-output schemas.
        validate_output=VALIDATE_OUTPUT,
        auth=build_auth(),
    )


mcp = build_server()

HEALTH_TIMEOUT = float(os.environ.get("MCP_HEALTH_TIMEOUT", "5"))


@mcp.custom_route("/health", methods=["GET"])
async def health(_request: Request) -> JSONResponse:
    """Health check (HTTP mode, unauthenticated): 200 if Mealie is reachable, else 503.

    Probes Mealie's public /api/app/about, so it also reports the live Mealie version.
    """
    body: dict = {"mcp_version": MEALIE_VERSION, "mealie_url": BASE_URL}
    try:
        async with httpx.AsyncClient(timeout=HEALTH_TIMEOUT, verify=VERIFY_SSL) as c:
            resp = await c.get(f"{BASE_URL}/api/app/about")
        resp.raise_for_status()
        body.update(status="ok", mealie="up", mealie_live_version=resp.json().get("version"))
        return JSONResponse(body)
    except Exception as exc:  # noqa: BLE001 - any failure means unhealthy
        body.update(status="unhealthy", mealie="down", error=type(exc).__name__)
        return JSONResponse(body, status_code=503)


def main() -> None:
    """Console entry point: stdio by default, `--http [port]` for HTTP."""
    argv = sys.argv[1:]
    if argv and argv[0] == "--http":
        port = int(argv[1]) if len(argv) > 1 else 8000
        host = os.environ.get("MCP_HOST", "127.0.0.1")
        mcp.run(transport="http", host=host, port=port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()

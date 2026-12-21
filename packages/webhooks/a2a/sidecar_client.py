"""HTTP client for the IdentyClaw auth sidecar (localhost only).

Canonical copy for the monorepo. Catalog installs sparse-checkout a single
``packages/<name>`` subdir, so platform packages vendor this file via
``scripts/sync-common.sh`` (do not import across package roots at runtime).
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _get_secret(name: str) -> str:
    """Credentials from the active Hermes profile secret_scope only.

    A miss means 'not configured' — no ambient process-env fallback.
    secret_scope is the audited credential source; an inherited env var is
    an unintended credential channel (delta review 2026-12-15, item 1).
    """
    try:
        from agent.secret_scope import get_secret

        val = get_secret(name)
    except Exception:
        val = None
    if val is not None and str(val).strip():
        return str(val).strip()
    return ""


def _env_config(name: str) -> str:
    """Non-secret configuration (host/port/home toggles): profile scope, then env.

    Never use for credentials — those must resolve via :func:`_get_secret` only.
    """
    val = _get_secret(name)
    if val:
        return val
    return (os.getenv(name) or "").strip()


def _truthy(raw: str) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


def _assert_loopback_host(host: str) -> str:
    """Sidecar must be loopback unless IDENTYCLAW_AUTH_HOST_ALLOW_NON_LOOPBACK."""
    cleaned = (host or "127.0.0.1").strip() or "127.0.0.1"
    if cleaned.lower() in _LOOPBACK_HOSTS:
        return cleaned
    if _truthy(_env_config("IDENTYCLAW_AUTH_HOST_ALLOW_NON_LOOPBACK")):
        return cleaned
    raise ValueError(
        f"IDENTYCLAW_AUTH_HOST={cleaned!r} is not loopback; set "
        "IDENTYCLAW_AUTH_HOST_ALLOW_NON_LOOPBACK=true to opt in "
        "(bearer token would otherwise leave the host)."
    )


def sidecar_base() -> str:
    host = _assert_loopback_host(_env_config("IDENTYCLAW_AUTH_HOST") or "127.0.0.1")
    port = _env_config("IDENTYCLAW_AUTH_PORT") or "9910"
    port = port.strip() or "9910"
    return f"http://{host}:{port}"


def sidecar_socket_path() -> Path:
    override = (_env_config("IDENTYCLAW_AUTH_SOCKET") or "").strip()
    if override:
        return Path(override).expanduser()
    port = (_env_config("IDENTYCLAW_AUTH_PORT") or "9910").strip() or "9910"
    name = "identyclaw-auth.sock" if port == "9910" else f"identyclaw-auth-{port}.sock"
    return _hermes_home() / "runtime" / name


def _hermes_home() -> Path:
    try:
        from hermes_constants import get_hermes_home

        home = get_hermes_home()
        if home:
            return Path(str(home)).expanduser().resolve()
    except Exception:
        pass
    raw = (
        _env_config("IDENTYCLAW_HOME")
        or _env_config("HERMES_APP_DIR")
        or _env_config("HERMES_HOME")
        or ""
    ).strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.home() / ".hermes").resolve()


def _normalize_sidecar_token(raw: str) -> str:
    """Strip accidental shell/dotenv quoting so env and on-disk tokens match."""
    token = (raw or "").strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        token = token[1:-1].strip()
    return token


def sidecar_token() -> str:
    env = _normalize_sidecar_token(_get_secret("IDENTYCLAW_SIDECAR_TOKEN") or "")
    if env:
        return env
    path = _hermes_home() / "secrets" / "identyclaw" / "sidecar-token"
    try:
        if path.is_file():
            return _normalize_sidecar_token(path.read_text(encoding="utf-8"))
    except OSError:
        pass
    return ""


def _headers(*, auth: bool = False) -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if auth:
        token = sidecar_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        headers["Content-Type"] = "application/json"
    return headers


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so a bearer token cannot be forwarded off-box."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(
            newurl,
            code,
            f"sidecar redirect refused ({code} → {newurl})",
            headers,
            fp,
        )


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirect)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_path: str, timeout: float = 60.0):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = unix_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_path)
        self.sock = sock


def _unix_ready(path: Path, timeout: float = 1.5) -> bool:
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(str(path))
        sock.close()
        return True
    except OSError:
        return False


def _open(req: urllib.request.Request, timeout: float):
    sock_path = sidecar_socket_path()
    if sock_path.exists() and _unix_ready(sock_path, timeout=min(float(timeout), 1.5)):
        parsed = urlparse(req.full_url)
        conn = _UnixHTTPConnection(str(sock_path), timeout=timeout)
        headers = {k: v for k, v in req.header_items()}
        conn.request(req.get_method(), parsed.path or "/", body=req.data, headers=headers)
        resp = conn.getresponse()
        if resp.status >= 400:
            raise urllib.error.HTTPError(
                req.full_url, resp.status, resp.reason, resp.headers, resp
            )
        return resp
    return _opener().open(req, timeout=timeout)


def _post(path: str, body: dict, timeout: float = 60.0) -> dict:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        sidecar_base().rstrip("/") + path,
        data=data,
        headers=_headers(auth=True),
        method="POST",
    )
    try:
        with _open(req, timeout=timeout) as resp:  # noqa: S310 — localhost sidecar
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read().decode("utf-8"))
        except Exception:
            payload = {"ok": False, "error": str(e), "status": e.code}
        payload.setdefault("ok", False)
        payload["_http_status"] = e.code
        return payload


def _get(path: str, timeout: float = 10.0, *, auth: bool = False) -> dict:
    req = urllib.request.Request(
        sidecar_base().rstrip("/") + path,
        headers=_headers(auth=auth),
        method="GET",
    )
    with _open(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


_EXPECTED_API = "v1"
_EXPECTED_LOGIN = "/v1/login_server"
_EXPECTED_SERVICE = "hermes-identyclaw-auth"


def _version_mismatch(payload: dict, *, path: str) -> bool:
    if payload.get("code") == "SIDECAR_VERSION_MISMATCH":
        return True
    # Old sidecars answer /v1/login_server with 404; that is a pin miss, not a 401.
    if path == _EXPECTED_LOGIN and payload.get("_http_status") == 404:
        return True
    return False


def health() -> bool:
    try:
        body = _get("/health")
        if not body.get("ok"):
            return False
        service = str(body.get("service") or "")
        if service and service != _EXPECTED_SERVICE:
            return False
        return True
    except Exception:
        return False


def health_report() -> dict[str, Any]:
    """Socket /health body, or a named failure. Never treats a pidfile as health."""
    try:
        body = _get("/health")
    except Exception as exc:
        return {"ok": False, "code": "SIDECAR_DOWN", "error": str(exc), "liveness": "socket"}
    if not isinstance(body, dict):
        return {"ok": False, "code": "SIDECAR_DOWN", "error": "non-object /health", "liveness": "socket"}
    body.setdefault("liveness", "socket")
    api = str(body.get("api") or "")
    login = str(body.get("login_server") or "")
    if api and api != _EXPECTED_API:
        body["ok"] = False
        body["code"] = "SIDECAR_VERSION_MISMATCH"
        body["error"] = f"sidecar api {api} != plugin pin {_EXPECTED_API}"
    elif login and login != _EXPECTED_LOGIN:
        body["ok"] = False
        body["code"] = "SIDECAR_VERSION_MISMATCH"
        body["error"] = f"sidecar login_server {login} != {_EXPECTED_LOGIN}"
    return body


def own_passport() -> dict[str, Any]:
    """Passport fields from RoditClient.getConfigOwnRodit() via the sidecar."""
    return _get("/v1/own_passport", timeout=30.0, auth=True)


def validate_jwt(
    token: str,
    *,
    audience: Optional[str] = None,
    issuer: Optional[str] = None,
) -> dict[str, Any]:
    """Validate a peer JWT. Audience/issuer default to own passport on the sidecar."""
    body: dict[str, Any] = {"token": token}
    if audience:
        body["audience"] = audience
    if issuer:
        body["issuer"] = issuer
    return _post("/v1/validate_jwt", body)


def login_server(api_endpoint: Optional[str] = None) -> dict[str, Any]:
    body: dict[str, Any] = {}
    if api_endpoint:
        body["apiEndpoint"] = api_endpoint
    result = _post("/v1/login_server", body, timeout=120.0)
    if isinstance(result, dict) and _version_mismatch(result, path="/v1/login_server"):
        result["ok"] = False
        result["code"] = "SIDECAR_VERSION_MISMATCH"
        result.setdefault(
            "error",
            "SIDECAR_VERSION_MISMATCH: plugin and sidecar disagree on POST /v1/login_server. "
            "This is not a peer 401 and not a webhook-gateway failure.",
        )
    return result


def authenticate_webhook(
    payload: str,
    signature: str,
    timestamp: str,
    *,
    public_key: str = "",
    headers: Optional[dict] = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "payload": payload,
        "signature": signature,
        "timestamp": timestamp,
    }
    if public_key:
        body["publicKey"] = public_key
    if headers:
        body["headers"] = headers
    return _post("/v1/authenticate_webhook", body)


def send_webhook(
    peer_base_url: str,
    *,
    hook_path: str = "hooks/wake",
    text: str = "",
    session_rodit_id: str = "",
    data: Optional[dict] = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "peerBaseUrl": peer_base_url,
        "hookPath": hook_path,
        "text": text,
    }
    if session_rodit_id:
        body["sessionRoditId"] = session_rodit_id
    if data:
        body["data"] = data
    return _post("/v1/send_webhook", body, timeout=120.0)


def proxy_login_timestamp() -> dict[str, Any]:
    return _get("/api/login/timestamp", auth=True)


def proxy_login(body: dict) -> tuple[int, dict]:
    """POST /api/login on the sidecar; returns (http_status, payload)."""
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        sidecar_base().rstrip("/") + "/api/login",
        data=data,
        headers=_headers(auth=True),
        method="POST",
    )
    try:
        with _open(req, timeout=120.0) as resp:  # noqa: S310
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read().decode("utf-8"))
        except Exception:
            payload = {"error": str(e)}
        return e.code, payload


# Keep infrequently-used stdlib imports referenced for static checkers.
_ = (socket, urlparse)

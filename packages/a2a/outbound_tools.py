"""Outbound Passport A2A tools — configured peers only (no core tool override)."""

from __future__ import annotations

import json
import logging
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Optional
from urllib.parse import urlparse, urlunparse

from plugins.platforms.a2a import protocol, security
from plugins.platforms.a2a.tools import (
    _DEFAULT_TIMEOUT,
    _ORCHESTRATE_MAX_WORKERS,
    _a2a_tools_available,
    _configured_peers,
    _fetch_card,
    _http_post_json,
    _match_peers_by_capability,
    _peer_from_entry,
    _reply_text_from_result,
    _rpc_url,
    a2a_discover as _core_a2a_discover,
    a2a_history as _core_a2a_history,
    a2a_list as _core_a2a_list,
)

logger = logging.getLogger(__name__)

_TOOLSET = "identyclaw_a2a"

# peer_url -> (jwt, expires_at_monotonic)
_peer_jwt_cache: dict[str, tuple[str, float]] = {}
_JWT_CACHE_TTL = 300.0


def _is_timeout_error(exc: BaseException) -> bool:
    """True for urllib/socket read timeouts (safe to retry once with same messageId)."""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return True
        if reason is not None and "timed out" in str(reason).lower():
            return True
    return "timed out" in str(exc).lower()


def clear_peer_jwt_cache(peer_url: str = "") -> None:
    """Drop cached Passport JWTs (all peers, or one base URL)."""
    base = (peer_url or "").rstrip("/")
    if not base:
        _peer_jwt_cache.clear()
        return
    _peer_jwt_cache.pop(base, None)

def _resolve_configured_peer(agent: str) -> Optional[dict]:
    """Resolve only named peers from config ``a2a_agents`` (never raw URLs)."""
    name = (agent or "").strip()
    if not name:
        return None
    if name.startswith(("http://", "https://")):
        return None
    entry = _configured_peers().get(name)
    if not entry:
        return None
    return _peer_from_entry(
        entry,
        capabilities=entry.get("capabilities", []) or [],
        tenant=entry.get("tenant", ""),
    )


class PassportMintError(RuntimeError):
    """Peer Passport JWT could not be minted — do not send unauthenticated RPC."""

    def __init__(
        self,
        peer_url: str,
        detail: str,
        *,
        http_status: Optional[int] = None,
        code: Optional[str] = None,
    ):
        self.peer_url = peer_url
        self.detail = detail
        self.http_status = http_status
        self.code = code or ""
        status = f" (HTTP {http_status})" if http_status else ""
        super().__init__(f"Passport login_server failed for {peer_url}{status}: {detail}")


def _default_port(scheme: str) -> Optional[int]:
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return None


def _origin_tuple(url: str) -> Optional[tuple[str, str, Optional[int]]]:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.hostname:
        return None
    scheme = parsed.scheme.lower()
    port = parsed.port if parsed.port is not None else _default_port(scheme)
    return (scheme, parsed.hostname.lower(), port)


def rpc_url_on_configured_peer(base_url: str, card: Optional[dict]) -> str:
    """Keep outbound RPC on the configured peer origin.

    Core ``_rpc_url`` prefers the Agent Card URL. A card that advertises a
    public or concierge origin can be unreachable from this host (hairpin /
    refused concierge). Same-origin card paths stay; a cross-origin card URL
    is rewritten onto the configured peer origin, keeping the card path.
    Health-checked endpoint selection is still a separate step.
    """
    configured = (base_url or "").rstrip("/")
    advertised = str(_rpc_url(base_url, card) or "").strip()
    if not advertised:
        return configured
    if advertised.startswith("/"):
        return configured + advertised
    cfg_origin = _origin_tuple(configured)
    adv_origin = _origin_tuple(advertised)
    if cfg_origin is None:
        return advertised.rstrip("/") or configured
    if adv_origin is None or adv_origin == cfg_origin:
        return advertised.rstrip("/")
    parsed_cfg = urlparse(configured)
    parsed_adv = urlparse(advertised)
    rewritten = parsed_cfg._replace(
        path=parsed_adv.path or parsed_cfg.path or "",
        params="",
        query=parsed_adv.query,
        fragment="",
    )
    return urlunparse(rewritten).rstrip("/")


def origin_responds(origin: str, timeout: float = 1.5) -> bool:
    """True when the origin accepts a TCP/HTTP response (including 401/404)."""
    base = (origin or "").rstrip("/")
    if not base:
        return False
    for path in ("/health", "/.well-known/agent-card.json", "/.well-known/agent.json"):
        req = urllib.request.Request(base + path, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                if 100 <= int(resp.status) < 600:
                    return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            continue
    return False


def select_rpc_url(base_url: str, card: Optional[dict]) -> str:
    """Probe the configured peer first, then pin RPC to the responding origin."""
    configured = (base_url or "").rstrip("/")
    pinned = rpc_url_on_configured_peer(base_url, card)
    if origin_responds(configured):
        return pinned
    advertised = str(_rpc_url(base_url, card) or "").strip()
    if advertised and origin_responds(advertised):
        return advertised.rstrip("/")
    return pinned


def _auth_header_passport(peer: dict) -> dict:
    """Static bearer from config, else login_server to the configured peer URL.

    Mint failures raise :class:`PassportMintError` instead of returning an empty
    Authorization header (which used to surface as a misleading peer 401/-32050).
    """
    auth = peer.get("auth") or {}
    if auth.get("type") == "bearer" and auth.get("token"):
        return {"Authorization": f"Bearer {auth['token']}"}
    base = (peer.get("url") or "").rstrip("/")
    if not base:
        raise PassportMintError(base or "<missing-url>", "peer url is empty")
    now = time.monotonic()
    cached = _peer_jwt_cache.get(base)
    if cached and now < cached[1]:
        return {"Authorization": f"Bearer {cached[0]}"}
    from . import sidecar_client

    # Peer login endpoint is the peer's own /api/login (gateway base).
    result = sidecar_client.login_server(api_endpoint=base)
    token = result.get("jwt_token")
    if not token:
        detail = (
            result.get("error")
            or result.get("message")
            or (result if isinstance(result, dict) else None)
            or "login_server returned no jwt_token"
        )
        if isinstance(detail, dict):
            detail = detail.get("message") or detail.get("error") or json.dumps(detail)
        code = result.get("code") if isinstance(result, dict) else None
        if code != "SIDECAR_VERSION_MISMATCH" and isinstance(detail, str) and "SIDECAR_VERSION_MISMATCH" in detail:
            code = "SIDECAR_VERSION_MISMATCH"
        raise PassportMintError(
            base,
            str(detail),
            http_status=result.get("_http_status") if isinstance(result, dict) else None,
            code=str(code) if code else None,
        )
    _peer_jwt_cache[base] = (token, now + _JWT_CACHE_TTL)
    return {"Authorization": f"Bearer {token}"}


def _send_task(agent_label: str, peer: dict, message: str, context_id: str) -> tuple[str, str, str]:
    """One SendMessage with at most one safe retry.

    - Timeout / URL read timeout → one retry with the **same** ``messageId`` (A2A idempotency).
    - HTTP 401 → clear JWT cache, remint, one retry with the same ``messageId``.
    Sync wait still uses the peer ``timeout`` (default 120s); lower it per peer in config
    if a hung peer is burning the turn budget.
    """
    base_url = peer.get("url", "")
    headers = _auth_header_passport(peer)
    timeout = int(peer.get("timeout", _DEFAULT_TIMEOUT))
    try:
        card = _fetch_card(base_url, headers, min(timeout, 30))
    except Exception:
        card = None
    ctx = context_id or protocol.new_context_id()
    safe_message = security.redact_outbound(message)
    msg = protocol.text_message(protocol.ROLE_USER, safe_message, context_id=ctx)
    # Freeze messageId so a timeout/401 retry is the same admission, not a second turn.
    message_id = str(msg.get("messageId") or protocol.new_task_id())
    msg["messageId"] = message_id
    rpc_body = {
        "jsonrpc": "2.0",
        "id": protocol.new_task_id(),
        "method": "SendMessage",
        "params": {"message": msg},
    }
    from plugins.platforms.a2a.tools import _select_jsonrpc_interface

    iface = _select_jsonrpc_interface(card)
    tenant = str(iface["tenant"]) if iface and iface.get("tenant") else str(peer.get("tenant") or "")
    if tenant:
        rpc_body["params"]["tenant"] = tenant
    security.audit("outbound", agent_label, rpc_body["id"], safe_message)
    protocol.persist_message(ctx, "user", safe_message, rpc_body["id"])
    rpc_url = select_rpc_url(base_url, card)

    def _post(hdrs: dict) -> dict:
        return _http_post_json(rpc_url, rpc_body, hdrs, timeout)

    try:
        resp = _post(headers)
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        clear_peer_jwt_cache(base_url)
        logger.info(
            "a2a outbound 401 from %s; reminting Passport JWT and retrying once (messageId=%s)",
            agent_label,
            message_id,
        )
        headers = _auth_header_passport(peer)
        resp = _post(headers)
    except Exception as e:
        if not _is_timeout_error(e):
            raise
        logger.info(
            "a2a outbound timeout calling %s; retrying once with same messageId=%s",
            agent_label,
            message_id,
        )
        resp = _post(headers)

    if "error" in resp:
        raise ValueError(
            f"Peer '{agent_label}' returned an error: {resp['error'].get('message', resp['error'])}"
        )
    payload = protocol.unwrap_send_message_response(resp.get("result", {}))
    reply = _reply_text_from_result(payload)
    reply_ctx, state = ctx, ""
    if isinstance(payload, dict):
        reply_ctx = payload.get("contextId", ctx)
        state = (payload.get("status") or {}).get("state", "")
    protocol.persist_message(reply_ctx, "agent", reply, rpc_body["id"])
    return reply, reply_ctx, state

_AUTH_ERR = "Error: peer '{agent}' rejected auth (HTTP {code}). Check Passport login / sidecar."
_HTTP_CALL_ERRORS = {
    401: _AUTH_ERR,
    403: _AUTH_ERR,
    429: "Error: peer '{agent}' rate limited us (HTTP 429). Retry later.",
}


def identyclaw_a2a_discover(args: dict, **kwargs: Any) -> str:
    """Discover an Agent Card (no Passport mint)."""
    return _core_a2a_discover(args, **kwargs)


def identyclaw_a2a_list(args: dict, **kwargs: Any) -> str:
    return _core_a2a_list(args, **kwargs)


def identyclaw_a2a_history(args: dict, **kwargs: Any) -> str:
    return _core_a2a_history(args, **kwargs)


def identyclaw_a2a_call(args: dict, **_: Any) -> str:
    agent = str(args.get("agent") or args.get("agent_name") or args.get("name") or "").strip()
    message = str(args.get("message") or args.get("text") or args.get("task") or "").strip()
    context_id = str(args.get("context_id") or args.get("contextId") or "").strip()
    if not agent or not message:
        return "Error: both 'agent' and 'message' are required."
    if agent.startswith(("http://", "https://")):
        return (
            "Error: pass a configured peer name from a2a_agents, not a raw URL. "
            "Passport login is minted only for allowlisted peers."
        )
    peer = _resolve_configured_peer(agent)
    if not peer or not peer.get("url"):
        return (
            f"Error: unknown agent '{agent}'. Configure it under 'a2a_agents' in config.yaml "
            "(name → url). Raw URLs are not accepted for Passport minting."
        )
    try:
        reply, reply_ctx, state = _send_task(agent, peer, message, context_id)
    except PassportMintError as e:
        base = (peer.get("url") or "").rstrip("/")
        _peer_jwt_cache.pop(base, None)
        if e.code == "SIDECAR_VERSION_MISMATCH":
            return (
                f"Error: SIDECAR_VERSION_MISMATCH — could not mint a Passport JWT for '{agent}'. "
                "This plugin calls POST /v1/login_server; the local auth sidecar did not. "
                "That is a plugin/sidecar pin miss, not a peer 401 and not a dead webhook gateway."
            )
        return (
            f"Error: could not mint Passport JWT for '{agent}' before calling the peer — {e.detail}. "
            "The local auth sidecar (socket /health on IDENTYCLAW_AUTH_PORT) is separate from the "
            "webhook gateway. A dead /hooks listener is WEBHOOK_GATEWAY_DOWN and does not mean "
            "this mint failed. Check `hermes identyclaw selftest`, then peer /api/login* "
            "(co-located peers may need http://127.0.0.1:<A2A_PORT> because public :8443 hairpins fail)."
        )
    except urllib.error.HTTPError as e:
        base = (peer.get("url") or "").rstrip("/")
        _peer_jwt_cache.pop(base, None)
        return _HTTP_CALL_ERRORS.get(e.code, "Error: call to '{agent}' failed — HTTP {code}.").format(
            agent=agent, code=e.code
        )
    except ValueError as e:
        return str(e)
    except Exception as e:
        return f"Error: call to '{agent}' failed — {e}."
    short_state = state.replace("TASK_STATE_", "").replace("_", "-").lower()
    header = f"[{agent} · context {reply_ctx}" + (f" · {short_state}" if state else "") + "]"
    body = reply or "(no text reply)"
    if state == protocol.STATE_INPUT_REQUIRED:
        body += (
            f"\n\n(The peer needs more input — answer by calling identyclaw_a2a_call again "
            f"with context_id '{reply_ctx}'.)"
        )
    return f"{header}\n{body}"


def identyclaw_a2a_orchestrate(args: dict, **_: Any) -> str:
    from concurrent.futures import ThreadPoolExecutor, as_completed

    capability = str(args.get("capability") or "").strip()
    message = str(args.get("message") or args.get("task") or "").strip()
    mode = str(args.get("mode") or "all").strip().lower()
    mode = mode if mode in ("all", "first", "best") else "all"
    context_id = str(args.get("context_id") or "").strip()
    if not message:
        return "Error: 'message' is required."
    if not capability:
        return "Error: 'capability' is required (or use '*' for all peers)."
    if not (matches := _match_peers_by_capability(capability)):
        return f"Error: no configured peers advertise capability '{capability}'."

    def _one(name: str, entry: dict) -> tuple[str, str]:
        peer = _peer_from_entry(entry, capabilities=entry.get("capabilities", []) or [])
        try:
            reply, _, _ = _send_task(name, peer, message, context_id)
            return name, reply or "(no reply)"
        except Exception as e:
            return name, f"Error: {e}"

    results: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=min(len(matches), _ORCHESTRATE_MAX_WORKERS)) as pool:
        futures = {pool.submit(_one, name, entry): name for name, entry in matches}
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
                if mode == "first" and not results[-1][1].startswith("Error:"):
                    for f in futures:
                        f.cancel()
                    break
            except Exception as e:
                results.append((futures[fut], f"Error: {e}"))
    results.sort(key=lambda r: r[0])
    successes = [(n, r) for n, r in results if not r.startswith("Error:")]
    if mode in ("best", "first"):
        if not successes:
            return "\n".join(["All peers failed:"] + [f"  {n}: {r}" for n, r in results])
        name, reply = max(successes, key=lambda r: len(r[1])) if mode == "best" else successes[0]
        return f"[{mode}: {name}]\n{reply}"
    return "\n".join(
        [f"Orchestrated '{capability}' to {len(matches)} peer(s):"]
        + [line for name, reply in results for line in (f"\n--- {name} ---", reply)]
    )


_TOOL_SPECS = (
    (
        "identyclaw_a2a_discover",
        identyclaw_a2a_discover,
        "Fetch and summarize a peer Agent Card (no Passport mint).",
        {
            "url": {
                "type": "string",
                "description": "Peer base URL (e.g. https://peer.example.com:8443).",
            }
        },
        ["url"],
    ),
    (
        "identyclaw_a2a_call",
        identyclaw_a2a_call,
        "Send a message to a peer configured under a2a_agents (Passport login minted only for that peer).",
        {
            "agent": {
                "type": "string",
                "description": "Configured peer name from a2a_agents (not a raw URL).",
            },
            "message": {"type": "string", "description": "Message / task text."},
            "context_id": {
                "type": "string",
                "description": "Optional continuing context id from a prior reply.",
            },
        },
        ["agent", "message"],
    ),
    (
        "identyclaw_a2a_list",
        identyclaw_a2a_list,
        "List configured a2a_agents peers.",
        {},
        [],
    ),
    (
        "identyclaw_a2a_history",
        identyclaw_a2a_history,
        "Show recent A2A conversation history for a context.",
        {
            "context_id": {"type": "string", "description": "Context id to inspect."},
        },
        ["context_id"],
    ),
    (
        "identyclaw_a2a_orchestrate",
        identyclaw_a2a_orchestrate,
        "Fan out a message to configured peers matching a capability (Passport mint per peer).",
        {
            "capability": {
                "type": "string",
                "description": "Capability tag to match (or '*' for all configured peers).",
            },
            "message": {"type": "string", "description": "Message / task text."},
            "mode": {
                "type": "string",
                "description": "all | first | best (default all).",
            },
            "context_id": {"type": "string", "description": "Optional shared context id."},
        },
        ["capability", "message"],
    ),
)


def register_tools(ctx) -> None:
    for name, handler, description, properties, required in _TOOL_SPECS:
        ctx.register_tool(
            name=name,
            toolset=_TOOLSET,
            handler=handler,
            description=description,
            schema={
                "type": "object",
                "properties": properties,
                "required": required,
            },
            check_fn=_a2a_tools_available,
            override=False,
        )

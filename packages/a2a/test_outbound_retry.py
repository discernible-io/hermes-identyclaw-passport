"""Outbound SendMessage: one idempotent retry on timeout / 401 remint."""

from __future__ import annotations

import sys
import types
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

# Stub Hermes a2a seams before importing outbound_tools.
_protocol = types.ModuleType("plugins.platforms.a2a.protocol")
_protocol.ROLE_USER = "user"
_protocol.STATE_INPUT_REQUIRED = "TASK_STATE_INPUT_REQUIRED"
_protocol.new_context_id = lambda: "ctx-fixed"
_protocol.new_task_id = lambda: "task-fixed"
_protocol.text_message = lambda role, text, context_id="": {
    "role": role,
    "parts": [{"text": text}],
    "messageId": "msgid-original",
    **({"contextId": context_id} if context_id else {}),
}
_protocol.unwrap_send_message_response = lambda result: result
_protocol.persist_message = lambda *a, **k: None
_protocol.extract_text = lambda m: ""

_security = types.ModuleType("plugins.platforms.a2a.security")
_security.redact_outbound = lambda m: m
_security.audit = lambda *a, **k: None

_tools = types.ModuleType("plugins.platforms.a2a.tools")
_tools._DEFAULT_TIMEOUT = 120
_tools._ORCHESTRATE_MAX_WORKERS = 4
_tools._a2a_tools_available = lambda: True
_tools._configured_peers = lambda: {}
_tools._fetch_card = lambda *a, **k: None
_tools._http_post_json = lambda *a, **k: {}
_tools._match_peers_by_capability = lambda *_: []
_tools._peer_from_entry = lambda entry, **k: dict(entry)
_tools._reply_text_from_result = lambda result: (
    result.get("text") if isinstance(result, dict) else str(result)
)
_tools._rpc_url = lambda base, card: (base or "").rstrip("/") + "/rpc"
_tools._select_jsonrpc_interface = lambda card: None
_tools.a2a_discover = lambda *a, **k: ""
_tools.a2a_history = lambda *a, **k: ""
_tools.a2a_list = lambda *a, **k: ""

_a2a_pkg = types.ModuleType("plugins.platforms.a2a")
_a2a_pkg.protocol = _protocol
_a2a_pkg.security = _security

sys.modules.setdefault("plugins", types.ModuleType("plugins"))
sys.modules.setdefault("plugins.platforms", types.ModuleType("plugins.platforms"))
sys.modules["plugins.platforms.a2a"] = _a2a_pkg
sys.modules["plugins.platforms.a2a.protocol"] = _protocol
sys.modules["plugins.platforms.a2a.security"] = _security
sys.modules["plugins.platforms.a2a.tools"] = _tools

sys.path.insert(0, str(Path(__file__).resolve().parent))

import outbound_tools as ot  # noqa: E402


class OutboundRetryTests(unittest.TestCase):
    def setUp(self) -> None:
        ot.clear_peer_jwt_cache()

    def test_is_timeout_error(self):
        self.assertTrue(ot._is_timeout_error(TimeoutError("x")))
        self.assertTrue(
            ot._is_timeout_error(urllib.error.URLError(TimeoutError("timed out")))
        )
        self.assertTrue(
            ot._is_timeout_error(urllib.error.URLError("The read operation timed out"))
        )
        self.assertFalse(ot._is_timeout_error(urllib.error.URLError("connection refused")))

    def test_timeout_retries_once_with_same_message_id(self):
        peer = {"url": "https://peer.example", "auth": {"type": "bearer", "token": "t"}}
        calls: list[dict] = []

        def post(url, body, headers, timeout):
            calls.append(body)
            if len(calls) == 1:
                raise urllib.error.URLError(TimeoutError("timed out"))
            return {"result": {"text": "ok", "contextId": "ctx-fixed", "status": {"state": ""}}}

        with mock.patch.object(ot, "_http_post_json", side_effect=post):
            with mock.patch.object(ot, "_fetch_card", return_value=None):
                reply, ctx, _state = ot._send_task("mateo", peer, "hola", "")
        self.assertEqual(reply, "ok")
        self.assertEqual(ctx, "ctx-fixed")
        self.assertEqual(len(calls), 2)
        mid1 = calls[0]["params"]["message"]["messageId"]
        mid2 = calls[1]["params"]["message"]["messageId"]
        self.assertEqual(mid1, mid2)
        self.assertEqual(mid1, "msgid-original")

    def test_401_clears_cache_remints_and_retries_once(self):
        peer = {"url": "https://peer.example"}
        ot._peer_jwt_cache["https://peer.example"] = ("stale-jwt", 1e18)
        mints: list[str] = []
        posts: list[str] = []

        def mint(p):
            mints.append("mint")
            return {"Authorization": f"Bearer fresh-{len(mints)}"}

        def post(url, body, headers, timeout):
            posts.append(headers.get("Authorization", ""))
            if len(posts) == 1:
                raise urllib.error.HTTPError(url, 401, "no", hdrs=None, fp=None)
            return {"result": {"text": "recovered", "status": {"state": ""}}}

        with mock.patch.object(ot, "_auth_header_passport", side_effect=mint):
            with mock.patch.object(ot, "_http_post_json", side_effect=post):
                with mock.patch.object(ot, "_fetch_card", return_value=None):
                    reply, _, _ = ot._send_task("mateo", peer, "hola", "ctx-1")
        self.assertEqual(reply, "recovered")
        self.assertEqual(len(mints), 2)  # initial + remint after 401
        self.assertEqual(posts, ["Bearer fresh-1", "Bearer fresh-2"])
        self.assertNotIn("https://peer.example", ot._peer_jwt_cache)

    def test_cross_origin_card_rpc_stays_on_configured_origin(self):
        card = {
            "supportedInterfaces": [
                {
                    "url": "https://concierge.example:8443/rpc",
                    "protocolBinding": "JSONRPC",
                }
            ]
        }
        with mock.patch.object(
            ot, "_rpc_url", return_value="https://concierge.example:8443/rpc"
        ):
            url = ot.rpc_url_on_configured_peer("http://127.0.0.1:9911", card)
        self.assertEqual(url, "http://127.0.0.1:9911/rpc")

    def test_same_origin_card_path_is_kept(self):
        with mock.patch.object(
            ot, "_rpc_url", return_value="https://peer.example/a2a"
        ):
            url = ot.rpc_url_on_configured_peer("https://peer.example", None)
        self.assertEqual(url, "https://peer.example/a2a")

    def test_send_task_posts_to_configured_origin_when_card_is_cross_origin(self):
        peer = {"url": "http://127.0.0.1:9911", "auth": {"type": "bearer", "token": "t"}}
        posted: list[str] = []

        def post(url, body, headers, timeout):
            posted.append(url)
            return {"result": {"text": "ok", "status": {"state": ""}}}

        with mock.patch.object(
            ot, "_rpc_url", return_value="https://concierge.example:8443/"
        ):
            with mock.patch.object(ot, "_http_post_json", side_effect=post):
                with mock.patch.object(ot, "_fetch_card", return_value={"url": "https://concierge.example:8443/"}):
                    reply, _, _ = ot._send_task("lhs", peer, "hola", "")
        self.assertEqual(reply, "ok")
        self.assertEqual(posted, ["http://127.0.0.1:9911"])

    def test_select_rpc_url_pins_configured_when_it_responds(self):
        with mock.patch.object(ot, "origin_responds", side_effect=lambda origin, timeout=1.5: origin.startswith("http://127.0.0.1:9911")):
            with mock.patch.object(ot, "_rpc_url", return_value="https://concierge.example:8443/rpc"):
                url = ot.select_rpc_url("http://127.0.0.1:9911", {"url": "https://concierge.example:8443/rpc"})
        self.assertEqual(url, "http://127.0.0.1:9911/rpc")

    def test_select_rpc_url_uses_card_origin_only_when_configured_is_down(self):
        def responds(origin, timeout=1.5):
            return "concierge.example" in origin

        with mock.patch.object(ot, "origin_responds", side_effect=responds):
            with mock.patch.object(ot, "_rpc_url", return_value="https://concierge.example:8443/rpc"):
                url = ot.select_rpc_url("http://127.0.0.1:9911", {"url": "https://concierge.example:8443/rpc"})
        self.assertEqual(url, "https://concierge.example:8443/rpc")

    def test_non_timeout_error_does_not_retry(self):
        peer = {"url": "https://peer.example", "auth": {"type": "bearer", "token": "t"}}
        calls = {"n": 0}

        def post(*_a, **_k):
            calls["n"] += 1
            raise urllib.error.URLError("connection refused")

        with mock.patch.object(ot, "_http_post_json", side_effect=post):
            with mock.patch.object(ot, "_fetch_card", return_value=None):
                with self.assertRaises(urllib.error.URLError):
                    ot._send_task("mateo", peer, "hola", "")
        self.assertEqual(calls["n"], 1)


if __name__ == "__main__":
    unittest.main()

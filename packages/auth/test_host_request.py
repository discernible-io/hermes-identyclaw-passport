"""host_request: sidecar session first, local idcp fallback."""

from __future__ import annotations

import unittest
from unittest import mock

try:
    from . import node_bridge, tools
except ImportError:  # flat plugin-dir import
    import node_bridge  # type: ignore
    import tools  # type: ignore


OK = {"ok": True, "status": 200, "baseUrl": "https://a", "path": "/v1/tip", "body": {"sha": "x"}}


class HostRequestTest(unittest.TestCase):
    def test_uses_sidecar_when_healthy(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", return_value=OK
        ) as sc, mock.patch.object(node_bridge, "run_idcp") as idcp:
            out = node_bridge.host_request("GET", "/v1/tip", body='{"a":1}', base="https://a")
        self.assertEqual(out, OK)
        sc.assert_called_once_with(
            "POST",
            "/v1/request",
            body={"method": "GET", "path": "/v1/tip", "body": '{"a":1}', "baseUrl": "https://a"},
            timeout=120.0,
        )
        idcp.assert_not_called()

    def test_falls_back_when_sidecar_down(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=False), mock.patch.object(
            node_bridge, "sidecar_request"
        ) as sc, mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            out = node_bridge.host_request("POST", "/v1/x", body="{}", base="https://a")
        self.assertEqual(out, OK)
        sc.assert_not_called()
        idcp.assert_called_once_with(["request", "POST", "/v1/x", "--body", "{}", "--base", "https://a"])

    def test_falls_back_on_older_sidecar_without_route(self) -> None:
        stale = {"ok": False, "error": "not found", "path": "/v1/request"}
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", return_value=stale
        ), mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            out = node_bridge.host_request("GET", "/v1/tip")
        self.assertEqual(out, OK)
        idcp.assert_called_once_with(["request", "GET", "/v1/tip"])

    def test_falls_back_when_sidecar_dies_mid_call(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", side_effect=ConnectionRefusedError()
        ), mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            node_bridge.host_request("GET", "/v1/tip")
        idcp.assert_called_once()

    def test_mutating_timeout_does_not_resend_via_idcp(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", side_effect=TimeoutError("timed out")
        ), mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            out = node_bridge.host_request("POST", "/v1/work", body="{}", base="https://a")
        self.assertFalse(out.get("ok"))
        self.assertEqual(out.get("code"), "SIDECAR_RESULT_UNKNOWN")
        idcp.assert_not_called()

    def test_mutating_connection_refused_falls_back(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", side_effect=ConnectionRefusedError()
        ), mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            out = node_bridge.host_request("PATCH", "/v1/work/x", body="{}", base="https://a")
        self.assertEqual(out, OK)
        idcp.assert_called_once()

    def test_get_timeout_still_falls_back(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", side_effect=TimeoutError("timed out")
        ), mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            out = node_bridge.host_request("GET", "/v1/tip")
        self.assertEqual(out, OK)
        idcp.assert_called_once()

    def test_route_helper_mutating_timeout_does_not_resend(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", side_effect=TimeoutError("timed out")
        ), mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            out = node_bridge.sidecar_route_or_idcp(
                "POST", "/v1/ensure_session", {"force": True}, ["ensure_session", "--force"]
            )
        self.assertEqual(out.get("code"), "SIDECAR_RESULT_UNKNOWN")
        idcp.assert_not_called()

    def test_api_errors_from_sidecar_are_returned_not_retried(self) -> None:
        err = {"ok": False, "error": "baseUrl not allowed", "code": "BASE_URL_NOT_ALLOWED"}
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", return_value=err
        ), mock.patch.object(node_bridge, "run_idcp") as idcp:
            out = node_bridge.host_request("GET", "/v1/tip", base="https://evil")
        self.assertEqual(out, err)
        idcp.assert_not_called()

    def test_tools_route_through_host_request(self) -> None:
        with mock.patch.object(node_bridge, "host_request", return_value=OK) as hr:
            tools.identyclaw_me({"base": "https://a"})
            tools.identyclaw_request({"method": "GET", "path": "/v1/tip"})
        self.assertEqual(
            hr.call_args_list,
            [
                mock.call("GET", "/api/me/identity", base="https://a"),
                mock.call(
                    "GET",
                    "/v1/tip",
                    body=None,
                    base=None,
                    probe=None,
                    timeout=None,
                ),
            ],
        )

    def test_probe_and_timeout_passed_to_sidecar(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", return_value=OK
        ) as sc, mock.patch.object(node_bridge, "run_idcp") as idcp:
            out = node_bridge.host_request(
                "GET", "/v1/feed", base="https://a", probe="/v1/tip", timeout=8.0
            )
        self.assertEqual(out, OK)
        sc.assert_called_once_with(
            "POST",
            "/v1/request",
            body={
                "method": "GET",
                "path": "/v1/feed",
                "baseUrl": "https://a",
                "probe": "/v1/tip",
                "timeoutMs": 8000,
            },
            timeout=13.0,
        )
        idcp.assert_not_called()

    def test_probe_ignored_on_idcp_fallback(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=False), mock.patch.object(
            node_bridge, "sidecar_request"
        ) as sc, mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            node_bridge.host_request("GET", "/v1/feed", probe="/v1/tip")
        sc.assert_not_called()
        idcp.assert_called_once_with(["request", "GET", "/v1/feed"])

    def test_route_helper_uses_sidecar_when_healthy(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", return_value=OK
        ) as sc, mock.patch.object(node_bridge, "run_idcp") as idcp:
            out = node_bridge.sidecar_route_or_idcp(
                "POST", "/v1/sign_file", {"addressee": "x"}, ["sign_file", "--addressee", "x"]
            )
        self.assertEqual(out, OK)
        sc.assert_called_once_with(
            "POST", "/v1/sign_file", body={"addressee": "x"}, timeout=120.0
        )
        idcp.assert_not_called()

    def test_route_helper_falls_back_when_sidecar_down(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_health", return_value=False), mock.patch.object(
            node_bridge, "sidecar_request"
        ) as sc, mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            out = node_bridge.sidecar_route_or_idcp(
                "GET", "/v1/sessions", None, ["list_sessions"]
            )
        self.assertEqual(out, OK)
        sc.assert_not_called()
        idcp.assert_called_once_with(["list_sessions"], timeout=120.0)

    def test_route_helper_falls_back_on_stale_route(self) -> None:
        stale = {"ok": False, "error": "not found", "path": "/v1/sign_file"}
        with mock.patch.object(node_bridge, "sidecar_health", return_value=True), mock.patch.object(
            node_bridge, "sidecar_request", return_value=stale
        ) as sc, mock.patch.object(node_bridge, "run_idcp", return_value=OK) as idcp:
            out = node_bridge.sidecar_route_or_idcp(
                "POST", "/v1/sign_file", {"addressee": "x"}, ["sign_file", "--addressee", "x"]
            )
        self.assertEqual(out, OK)
        sc.assert_called_once()
        idcp.assert_called_once_with(["sign_file", "--addressee", "x"], timeout=120.0)

    def test_verify_file_rpc_goes_straight_to_idcp(self) -> None:
        with mock.patch.object(node_bridge, "sidecar_request") as sc, mock.patch.object(
            node_bridge, "run_idcp", return_value=OK
        ) as idcp:
            tools.identyclaw_verify_file(
                {"sig": "pkg", "hash": "aa", "rpc": True}
            )
        sc.assert_not_called()
        argv = idcp.call_args[0][0]
        self.assertIn("--rpc", argv)
        self.assertIn("--sig", argv)


if __name__ == "__main__":
    unittest.main()

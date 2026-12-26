"""Unit tests for ArcanumFleet ShadowAgent (stdlib only, includes fake SOCKS5 server)."""

import json
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import shadow_agent


def _start_fake_socks5_server(response_body: bytes, *, chunked: bool = False) -> tuple:
    """Tiny local SOCKS5 server returning a variable-length domain reply + HTTP/1.1 response."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def handle() -> None:
        conn, _ = srv.accept()
        try:
            conn.recv(3)  # greeting
            conn.sendall(b"\x05\x00")
            hdr = conn.recv(4)
            if hdr[3] == 3:
                dlen = conn.recv(1)[0]
                conn.recv(dlen + 2)
            # Variable-length domain reply (ATYP=0x03, >10 bytes total!)
            bound = b"exit.nym.local"
            reply = b"\x05\x00\x00\x03" + bytes([len(bound)]) + bound + struct.pack("!H", 443)
            conn.sendall(reply)
            conn.recv(4096)  # HTTP POST
            if chunked:
                chunk_hex = f"{len(response_body):x}".encode("ascii")
                http = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n"
                    + chunk_hex + b"\r\n" + response_body + b"\r\n0\r\n\r\n"
                )
            else:
                http = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n\r\n"
                    + response_body
                )
            conn.sendall(http)
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=handle, daemon=True)
    t.start()
    return port, t


class TestShadowAgent(unittest.TestCase):
    def test_nym_disconnect_fails_closed_with_zero_leaked_requests(self) -> None:
        with patch("shadow_agent._socks5h_http_post", side_effect=ConnectionRefusedError("nym down")):
            with patch("urllib.request.urlopen") as mock_direct:
                rec = shadow_agent.run_shadow_tick(transport="nym-mixnet")
        self.assertTrue(rec["fail_closed"])
        self.assertEqual(rec["verdict"], "PAUSE")
        self.assertEqual(rec["leaked_direct_requests"], 0)
        self.assertFalse(rec["auto_promote"])
        mock_direct.assert_not_called()

    def test_failed_direct_rpc_also_pauses_never_allows(self) -> None:
        with patch("urllib.request.urlopen", side_effect=OSError("rpc unreachable")):
            rec = shadow_agent.run_shadow_tick(transport="direct-rpc")
        self.assertTrue(rec["fail_closed"])
        self.assertEqual(rec["verdict"], "PAUSE")

    def test_fake_socks5_variable_reply_and_chunked_http(self) -> None:
        rpc_json = json.dumps({"jsonrpc": "2.0", "id": 1, "result": hex(3_000_000_000)}).encode("utf-8")
        port, t = _start_fake_socks5_server(rpc_json, chunked=True)
        with tempfile.TemporaryDirectory() as td:
            journal = Path(td) / "journal.jsonl"
            rec = shadow_agent.run_shadow_tick(
                transport="nym-mixnet",
                journal_path=journal,
                nym_proxy=("127.0.0.1", port),
                rpc_url="http://bnb-testnet.local/rpc",
            )
            t.join(timeout=3)
            self.assertFalse(rec["fail_closed"])
            self.assertEqual(rec["verdict"], "ALLOW")
            self.assertEqual(rec["gas_gwei"], 3.0)
            self.assertEqual(rec["leaked_direct_requests"], 0)
            self.assertEqual(len(journal.read_text(encoding="utf-8").strip().splitlines()), 1)

    def test_human_approval_enforces_allow_verdict(self) -> None:
        paused = {"verdict": "PAUSE", "fail_closed": True}
        self.assertFalse(shadow_agent.approve_human_promotion(paused, "ok")["ok"])
        allowed = {"verdict": "ALLOW", "fail_closed": False}
        res = shadow_agent.approve_human_promotion(allowed, "Verified on BNB testnet")
        self.assertTrue(res["ok"])
        self.assertTrue(res["record"]["human_approved"])


if __name__ == "__main__":
    unittest.main()

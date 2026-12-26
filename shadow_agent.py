"""ArcanumFleet ShadowAgent — BNB Chain Testnet + Nym Mixnet Fail-Closed Shadow Agent.

Demonstrates RPC-level watchlist privacy on BNB Smart Chain Testnet (Chain ID 97):
- Direct RPC mode: queries BNB Testnet directly (origin IP visible to RPC provider).
- Nym Mixnet mode: routes JSON-RPC strictly through a local Nym SOCKS5h proxy
  (remote DNS, origin IP hidden). Strictly FAIL-CLOSED: if Nym is unreachable
  OR any RPC response fails, the agent immediately enters PAUSE and leaks 0
  requests to the direct RPC.
- Deterministic 3-gate shadow pipeline (gas_cap, pool_depth, route_impact)
  logging append-only JSONL verdicts with auto_promote=False (human-gated).

Python 3.9 typing, stdlib only (built-in RFC 1928 SOCKS5h + chunked HTTP/1.1).
"""

import argparse
import datetime
import json
import socket
import ssl
import struct
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BNB_TESTNET_RPC = "https://bsc-testnet-rpc.publicnode.com"
BNB_TESTNET_CHAIN_ID = 97
DEFAULT_NYM_SOCKS5 = ("127.0.0.1", 1080)
MAX_RESPONSE_BYTES = 1_048_576


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF from SOCKS5 proxy")
        buf.extend(chunk)
    return bytes(buf)


def _decode_chunked(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    total = len(data)
    while pos < total:
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_line = data[pos:crlf].split(b";", 1)[0].strip()
        if not size_line:
            break
        chunk_size = int(size_line, 16)
        pos = crlf + 2
        if chunk_size == 0:
            break
        out.extend(data[pos : pos + chunk_size])
        pos += chunk_size + 2  # skip trailing \r\n
    return bytes(out)


def _socks5h_http_post(
    url: str,
    body: bytes,
    proxy_host: str,
    proxy_port: int,
    timeout: float = 15.0,
) -> Tuple[int, bytes]:
    """Minimal stdlib RFC 1928 SOCKS5h (remote DNS) + optional TLS HTTP/1.1 POST.

    Handles variable-length SOCKS5 replies (IPv4, domain, IPv6) and chunked
    HTTP/1.1 transfer encoding. Strictly fail-closed: raises on any proxy or
    handshake error without ever falling back to a direct socket.
    """
    parsed = urllib.parse.urlparse(url)
    target_host = parsed.hostname or ""
    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    target_path = parsed.path or "/"
    if parsed.query:
        target_path += "?" + parsed.query

    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        # SOCKS5 greeting: version 5, 1 auth method (0x00 = no auth)
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2)
        if greeting[0] != 5 or greeting[1] != 0:
            raise ConnectionError("Nym SOCKS5 handshake rejected")

        # SOCKS5 CONNECT with domain name (ATYP=0x03 -> remote DNS, no local DNS leak)
        host_bytes = target_host.encode("utf-8")
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", target_port)
        sock.sendall(req)

        # Variable-length RFC 1928 reply header: VER, REP, RSV, ATYP
        hdr = _recv_exact(sock, 4)
        if hdr[0] != 5 or hdr[1] != 0:
            raise ConnectionError(f"Nym SOCKS5 connect failed (code={hdr[1]})")
        atyp = hdr[3]
        if atyp == 1:  # IPv4 (4 bytes) + port (2 bytes)
            _recv_exact(sock, 6)
        elif atyp == 3:  # Domain (1 len byte + domain + 2 port bytes)
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        elif atyp == 4:  # IPv6 (16 bytes) + port (2 bytes)
            _recv_exact(sock, 18)
        else:
            raise ConnectionError(f"Unsupported SOCKS5 ATYP={atyp}")

        conn: socket.socket = sock
        if parsed.scheme == "https":
            ctx = ssl.create_default_context()
            conn = ctx.wrap_socket(sock, server_hostname=target_host)

        http_req = (
            f"POST {target_path} HTTP/1.1\r\n"
            f"Host: {target_host}\r\n"
            f"Content-Type: application/json\r\n"
            f"Accept: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8") + body
        conn.sendall(http_req)

        chunks: List[bytes] = []
        total = 0
        while total < MAX_RESPONSE_BYTES:
            chunk = conn.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        header_raw, _, resp_body = raw.partition(b"\r\n\r\n")
        header_text = header_raw.decode("latin-1", errors="ignore")
        status_line = header_text.split("\r\n", 1)[0]
        parts = status_line.split(" ", 2)
        status_code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 500

        if "transfer-encoding: chunked" in header_text.lower():
            resp_body = _decode_chunked(resp_body)
        return status_code, resp_body
    finally:
        try:
            sock.close()
        except Exception:
            pass


def rpc_call(
    method: str,
    params: Optional[List[Any]] = None,
    *,
    transport: str = "nym-mixnet",
    rpc_url: str = BNB_TESTNET_RPC,
    nym_proxy: Tuple[str, int] = DEFAULT_NYM_SOCKS5,
    timeout: float = 12.0,
) -> Dict[str, Any]:
    """Execute a read-only BNB Chain Testnet JSON-RPC call over direct or Nym Mixnet."""
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode("utf-8")
    t0 = time.perf_counter()

    if transport == "nym-mixnet":
        try:
            status, raw = _socks5h_http_post(rpc_url, payload, nym_proxy[0], nym_proxy[1], timeout=timeout)
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            data = json.loads(raw.decode("utf-8"))
            ok = status == 200 and "result" in data and "error" not in data
            return {
                "ok": ok,
                "transport": "nym-mixnet",
                "fail_closed": not ok,
                "leaked_direct_requests": 0,
                "latency_ms": elapsed_ms,
                "result": data.get("result"),
                "error": None if ok else f"RPC error (status={status})",
            }
        except Exception as exc:
            # STRICT FAIL-CLOSED: never fall back to direct RPC!
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": False,
                "transport": "nym-mixnet",
                "status": "PAUSE",
                "fail_closed": True,
                "leaked_direct_requests": 0,
                "latency_ms": elapsed_ms,
                "error": f"Nym Mixnet unavailable ({type(exc).__name__}): paused fail-closed with 0 leaked requests",
            }

    # Direct public RPC (origin IP visible to RPC provider)
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "ArcanumFleet-ShadowAgent/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES)
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            data = json.loads(raw.decode("utf-8"))
            ok = "result" in data and "error" not in data
            return {
                "ok": ok,
                "transport": "direct-rpc",
                "fail_closed": not ok,
                "leaked_direct_requests": 1,
                "latency_ms": elapsed_ms,
                "result": data.get("result"),
                "error": None if ok else "JSON-RPC error",
            }
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "ok": False,
            "transport": "direct-rpc",
            "fail_closed": True,
            "leaked_direct_requests": 1,
            "latency_ms": elapsed_ms,
            "error": str(exc),
        }


def evaluate_shadow_gates(
    gas_gwei: float,
    pool_depth_usd: float,
    est_impact_bps: float,
    *,
    transport_paused: bool = False,
) -> Dict[str, Any]:
    """Deterministic 3-gate shadow evaluation (fresh synthetic thresholds)."""
    if transport_paused:
        return {
            "gates": {"gas_cap": "PAUSE", "pool_depth": "PAUSE", "route_impact": "PAUSE"},
            "verdict": "PAUSE",
            "auto_promote": False,
            "human_approved": False,
        }

    gas_gate = "ALLOW" if gas_gwei <= 5.0 else "SKIP"
    depth_gate = "ALLOW" if pool_depth_usd >= 25_000.0 else "SKIP"
    impact_gate = "ALLOW" if est_impact_bps <= 75.0 else "SKIP"
    verdict = "ALLOW" if all(g == "ALLOW" for g in (gas_gate, depth_gate, impact_gate)) else "SKIP"
    return {
        "gates": {
            "gas_cap": gas_gate,
            "pool_depth": depth_gate,
            "route_impact": impact_gate,
        },
        "verdict": verdict,
        "auto_promote": False,
        "human_approved": False,
    }


def approve_human_promotion(record: Dict[str, Any], approver_note: str) -> Dict[str, Any]:
    """Explicit human-gated Crown approval: refuses PAUSE or SKIP records."""
    if record.get("verdict") != "ALLOW" or record.get("fail_closed"):
        return {
            "ok": False,
            "human_approved": False,
            "error": f"Cannot promote record with verdict={record.get('verdict')} (fail_closed={record.get('fail_closed')})",
        }
    clean_note = (approver_note or "").strip()
    if not clean_note:
        return {"ok": False, "human_approved": False, "error": "Explicit approver note required"}
    updated = dict(record)
    updated["human_approved"] = True
    updated["approver_note"] = clean_note
    return {"ok": True, "record": updated}


def run_shadow_tick(
    transport: str = "nym-mixnet",
    journal_path: Optional[Path] = None,
    nym_proxy: Tuple[str, int] = DEFAULT_NYM_SOCKS5,
    rpc_url: str = BNB_TESTNET_RPC,
    pool_depth_usd: float = 42_000.0,
    est_impact_bps: float = 45.0,
) -> Dict[str, Any]:
    gas_res = rpc_call("eth_gasPrice", transport=transport, rpc_url=rpc_url, nym_proxy=nym_proxy)
    # Fail closed on ANY unsuccessful RPC response (never treat failed 0.0 gas as ALLOW!)
    paused = not bool(gas_res.get("ok"))
    gas_gwei = 0.0
    if gas_res.get("ok") and isinstance(gas_res.get("result"), str):
        gas_gwei = round(int(gas_res["result"], 16) / 1e9, 4)

    gate_eval = evaluate_shadow_gates(
        gas_gwei=gas_gwei,
        pool_depth_usd=pool_depth_usd,
        est_impact_bps=est_impact_bps,
        transport_paused=paused,
    )
    record: Dict[str, Any] = {
        "ts_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "network": "bnb-testnet",
        "chain_id": BNB_TESTNET_CHAIN_ID,
        "transport": transport,
        "mode": "SHADOW",
        "gas_gwei": gas_gwei,
        "latency_ms": gas_res.get("latency_ms", 0.0),
        "leaked_direct_requests": gas_res.get("leaked_direct_requests", 0),
        "fail_closed": paused,
        **gate_eval,
    }
    if gas_res.get("error"):
        record["note"] = gas_res["error"]

    if journal_path:
        journal_path.parent.mkdir(parents=True, exist_ok=True)
        with journal_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description="ArcanumFleet ShadowAgent (BNB Testnet + Nym Mixnet)")
    parser.add_argument("--transport", choices=["nym-mixnet", "direct-rpc"], default="nym-mixnet")
    parser.add_argument("--nym-host", default="127.0.0.1")
    parser.add_argument("--nym-port", type=int, default=1080)
    parser.add_argument("--journal", default="shadow_journal.jsonl")
    args = parser.parse_args()

    rec = run_shadow_tick(
        transport=args.transport,
        journal_path=Path(args.journal),
        nym_proxy=(args.nym_host, args.nym_port),
    )
    print(json.dumps(rec, indent=2))


if __name__ == "__main__":
    main()

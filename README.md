# ArcanumFleet ShadowAgent — BNB Privacy Hackathon (Nym Track)

**Origin-IP-hidden, fail-closed shadow-first agent for BNB Smart Chain Testnet (Chain ID 97) routed through the Nym Mixnet.**

- **Demo Video:** https://youtu.be/me3cKgrJAcc
- **Live Interactive Demo:** https://arcanumfleet.tech/shadow-agent.html

## Verified Live Nym Mixnet Benchmark (BNB Smart Chain Testnet, Chain ID 97)

| Transport | Live Gas Price | Measured Latency | Leaked Direct Requests | Verdict |
|---|---:|---:|---:|---|
| **Direct Public RPC** | `0.1 gwei` | `213.3 ms` | `1` (origin IP visible) | `ALLOW` |
| **Nym Mixnet (`v1.1.91`, `127.0.0.1:1080`)** | `0.1 gwei` | `1367.9 ms` (`+1154.6 ms`) | **`0`** (origin IP hidden) | `ALLOW` |
| **Nym Disconnected (Fail-Closed)** | `0.0 gwei` | `7.3 ms` | **`0`** (never falls back) | **`PAUSE`** |

## Why It Matters
Even a read-only DeFi agent leaks its watchlist and intent when polling a public RPC directly (origin IP + query timing + target contracts). **ShadowAgent** routes read-only BNB Chain Testnet RPC queries through a local **Nym Mixnet SOCKS5h proxy** (remote DNS, origin IP hidden) and enforces a **strict fail-closed privacy guard**: if Nym disconnects, the agent immediately enters `PAUSE` and leaks **0** requests to the direct RPC.

## Architecture
1. **Direct RPC vs. Nym Mixnet Split-Screen:** Compare RPC-level metadata exposure and measured latency (ms) side-by-side.
2. **Strict Fail-Closed Transport (`PAUSE`):** Cutting Nym immediately halts polling with `leaked_direct_requests: 0` (never falls back to direct RPC).
3. **Deterministic 3-Gate Shadow Pipeline:** Evaluates `gas_cap`, `pool_depth`, and `route_impact` in `SHADOW` mode, logging append-only JSONL verdicts.
4. **Human-Gated Promotion (`auto_promote: false`):** Explicit human approval required before any BNB Testnet action.

## Quickstart & Tests

```bash
python3 -m unittest discover tests -v
python3 shadow_agent.py --transport nym-mixnet   # Fails closed (PAUSE) if Nym SOCKS5 is not running
python3 shadow_agent.py --transport direct-rpc   # Live BNB Chain Testnet RPC baseline
```

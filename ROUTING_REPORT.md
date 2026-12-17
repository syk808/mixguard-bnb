# MixGuard BNB — Nym Routing Report (Proof of Routing)

- **Generated:** `2026-12-17T08:35:55.329Z`
- **Track:** Nym — Network Privacy for Wallets, Apps and Agents ($10,000 USD)
- **Transport:** `@nymproject/mix-fetch@3.1.2 (@nymproject/mix-tunnel@0.3.7)` (in-process `smolmix` 5-hop Sphinx mixnet)
- **Runtime:** Node.js `26.15.0` + Browser WASM (`docs/`)
- **Failure Policy:** `fail-closed` (max concurrency: `2`, `forceTls: true`, `disableCoverTraffic: true`)
- **Privacy Hygiene Notice:** Operator clearnet IP is redacted to RFC 5737 documentation address (`203.0.113.7 (redacted RFC 5737)`). No private keys or personal identifiers are included.

---

## Part 1 — Outbound Flows (Mixnet vs Clearnet)

Every destination contacted by application code, `ethers v6`, `viem`, and the Nym tunnel runtime:

| Flow | Destination | Protocol | Route | Purpose / Clearnet Justification |
| :--- | :--- | :---: | :---: | :--- |
| Nym Network Topology & Exit Discovery | `https://validator.nymtech.net` | `HTTPS` | **clearnet** | Required tunnel bootstrap: the Nym client must fetch topology before constructing Sphinx packets. |
| Nym Entry Gateway WebSocket | `wss://<selected-entry-gateway>:9001` | `WSS` | **clearnet** | Required tunnel transport: the entry gateway sees client IP but never sees destination hosts or payloads. |
| BSC Testnet JSON-RPC (ethers v6 mixGetUrl) | `https://bsc-testnet-rpc.publicnode.com` | `HTTPS` | **mixnet** | Wallet balance queries, nonce/gas lookup, contract bytecode checks, and signed eth_sendRawTransaction broadcasts |
| BSC Testnet JSON-RPC (viem custom mixFetch transport) | `https://bsc-testnet-rpc.publicnode.com` | `HTTPS` | **mixnet** | Block head sync (eth_blockNumber) and smart contract state reads (USDCMock.totalSupply & MixGuardTreasury.getTreasurySummary) |
| BNB/USDT Spot Reference Feed | `https://api.coingecko.com/api/v3/simple/price?ids=binancecoin&vs_currencies=usd` | `HTTPS` | **mixnet** | Fetch BNB/USDT mark price for treasury USD exposure estimation without leaking operator IP |
| Source-IP Echo Verification (Mixnet Path) | `https://api.ipify.org (fallbacks: icanhazip.com, checkip.amazonaws.com)` | `HTTPS` | **mixnet** | Positive proof that outbound HTTPS exits via a Nym IP Packet Router rather than client IP |
| Source-IP & Latency Direct Baseline (Report Only) | `https://api.ipify.org + https://bsc-testnet-rpc.publicnode.com (baseline phase)` | `HTTPS` | **clearnet** | Executed exclusively during the explicit post-app baseline measurement phase of the Routing Report; never used in production app flows. |
| OS DNS Resolution (Bootstrap Only) | `Local OS / system resolver (UDP/53 or DoH)` | `OS-DNS` | **clearnet** | OS-level DNS for bootstrap hosts only; routed application hostnames (BSC RPC, CoinGecko API, echo IP) are resolved inside the Nym exit IPR, not by the local OS. |

---

## Part 2 — Source-IP Echo Verification

Same echo service queried through `mixFetch` (Nym 5-hop mixnet) and native `fetch` (direct baseline run after app phase):

| Check | Value |
| :--- | :--- |
| Echo Service | `https://api.ipify.org` |
| Source IP via Nym Mixnet | `77.90.35.18` |
| Source IP via Clearnet (Direct) | `203.0.113.7 (redacted RFC 5737)` |
| Addresses Differ | **TRUE (PASS)** |
| Auto-Discovered Nym Exit IPR | `F9RTXv5yfuMmypHSwumi2sJqP3fJvgxUzuYeRZCxkzmk.H4sM2upwZQgwH5oDFpprsMcUAU2mXdvVWoJMK7cdexZ3@829RPXckgMHZq8WQktN1CFUZrtBczBC4hBQ9zZifVwBZ` |

---

## Part 3 — Bypass Detection & Enforcement

### 3A. Node.js Runtime Bypass Audit (`net.client.socket`)

- **Mechanism:** `node:diagnostics_channel (net.client.socket)` on Node.js `26.15.0`
- **Setup Phase Tunnel Hosts:** `127.0.0.1` _(local proxy endpoint used for Nym bootstrap `validator.nymtech.net` and entry gateway `wss://...:9001` in this environment; note that **0 TCP sockets of any kind** were opened during the entire `app` phase)_
- **App Phase Direct Connections:**

| Socket Destination (App Phase) | Count |
| :--- | :---: |
| _(none — 0 direct TCP sockets opened during app phase)_ | 0 |

- **Bypass Verdict:** **`PASS`** (Bypass hosts detected: `0`)

### 3B. Negative-Control Proof (Proving the Detector Catches a Leak)

To prove the monitor does not silently print `PASS`, `scripts/verify-bypass-negative.mjs` injects a deliberate native `fetch()` call to `127.0.0.1` during the `app` phase:

- **Injected Bypass Host:** `127.0.0.1`
- **Detected Bypass Hosts:** `127.0.0.1`
- **Result:** **`CAUGHT_FAIL`** (monitor exits non-zero as expected)

### 3C. Known Limits of Node.js Bypass Check

- Captures new TCP client socket attempts only; idle HTTP Keep-Alive reuse is avoided by running all direct baselines strictly AFTER the app phase.
- Does not capture UDP (QUIC) or OS-level DNS lookups; bootstrap OS DNS is listed explicitly in Part 1 outbound flows, and routed hosts resolve inside the Nym exit IPR.
- Detects bypasses in Node.js (detection-only); hard platform-level enforcement is provided in the browser build via Content-Security-Policy (connect-src) omitting BSC RPC hosts.

### 3D. Browser Leak Guard + Content Security Policy (Enforcement)

- **Page-Level Leak Guard (`web/src/leakGuard.ts`):** Startup window.fetch + XMLHttpRequest.prototype.open fail-closed interceptor (logs loudly even when privacy flag is toggled off).
- **Platform-Level CSP (`web/index.html`):** `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; worker-src 'self' blob:; connect-src 'self' https://validator.nymtech.net https://*.nymtech.net wss:;`
- **Routed Hosts Explicitly Omitted from `connect-src`:** `bsc-testnet-rpc.publicnode.com, api.coingecko.com, api.ipify.org, icanhazip.com, checkip.amazonaws.com` — any direct clearnet HTTP/HTTPS `fetch`, `XHR`, `EventSource`, or `sendBeacon` to these hosts is blocked by the browser engine itself (`wss:` is permitted for dynamic Nym entry gateway connections under `forceTls: true`).

---

## Part 4 — Tunnel Cold-Start & Multi-Flow Median Latency

- **Tunnel Cold-Start (`setupMixTunnel`):** **7520 ms**
- **Warm-Up Request (`HEAD/GET` health check):** **7148 ms**

| Flow | SDK / Transport | Runs | Mixnet Median | Clearnet Median | Mixnet Overhead |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Source-IP Echo (api.ipify.org) | `mixFetch` | 3 | **1067 ms** | 265 ms | +802 ms |
| BSC Testnet eth_blockNumber | `viem` | 3 | **3068 ms** | 1092 ms | +1976 ms |
| BSC Testnet eth_call USDCMock.totalSupply() | `viem` | 3 | **1199 ms** | 306 ms | +893 ms |
| BSC Testnet eth_getBalance (MixGuardTreasury) | `ethers` | 3 | **1214 ms** | 327 ms | +887 ms |
| BSC Testnet eth_getCode (MixGuardTreasury) | `ethers` | 3 | **1595 ms** | 313 ms | +1282 ms |
| BSC Testnet Signed Tx (recordPrivateDispatch + wait) | `ethers (signed tx)` | 1 | **6648 ms** | N/A (mixnet-only tx) | — |

---

## Live BNB Smart Chain Testnet Execution Proof

Every read (`eth_blockNumber`, `eth_getBalance`, `eth_getCode`, `eth_call`) and signed transaction broadcast (`eth_sendRawTransaction`) below ran over Nym during the audited `app` phase with **0 direct RPC sockets**:

| Artifact | Value |
| :--- | :--- |
| Network | BNB Smart Chain Testnet (`chainId 97`) |
| RPC Endpoint (Mixnet-Routed) | `https://bsc-testnet-rpc.publicnode.com` |
| `MixGuardTreasury` Contract | [`0xf7845370e0be0F1eb5FafdD39746BCa46654F5F5`](https://testnet.bscscan.com/address/0xf7845370e0be0F1eb5FafdD39746BCa46654F5F5) |
| Contract Deploy Tx | `0x567bc4df878ddff8218cf1921e20fe628c7d9154693e2b5ba0ecd77f94ef3fdb` |
| **Mixnet-Routed Heartbeat Tx (`recordPrivateDispatch`)** | [`0xfde4c0d555d2ef09d5a12969680f18769afcaff2fb1cf1cb671248143f5affbc`](https://testnet.bscscan.com/tx/0xfde4c0d555d2ef09d5a12969680f18769afcaff2fb1cf1cb671248143f5affbc) |
| **Mixnet-Routed Capped Payout Tx (`executeCappedPayout`)** | [`0xcbde11405e3a8690c31eefaa3bf401aa87681c1520ec1ed02090e374de0c2ea3`](https://testnet.bscscan.com/tx/0xcbde11405e3a8690c31eefaa3bf401aa87681c1520ec1ed02090e374de0c2ea3) |
| Verified Route Proof Hash | `0x40022a3b3688ef20d7dec73d07d68e8adbb2ca4d924ff44f686524b9f1a0c8b6` |
| BSC Testnet Block (via Nym) | `148971365` |
| Official `USDCMock` `totalSupply()` (via Nym `viem`) | `12716538900000` |
| BNB/USDT Spot Feed (via Nym) | `$433.72` |

---

## Honest Threat Model

### Protected by MixGuard BNB + Nym Mixnet
- Hides operator/agent source IP address, ISP, and geographic location from BSC RPC providers (bsc-testnet-rpc.publicnode.com) and price APIs.
- Routes all BNB Chain RPC reads, price queries, and signed broadcasts through 5-hop Sphinx mixnet packets (benchmark/demo runs with disableCoverTraffic=true for lower latency; enable cover traffic in production for full timing-correlation resistance).
- Blocks accidental clearnet RPC leaks via Fail-Closed MixGuardFirewall, Node.js net.client.socket audit (never auto-whitelisting loopback proxy hosts), browser Leak Guard, and CSP connect-src enforcement.
- Enforces on-chain per-tx and daily spend caps inside MixGuardTreasury.sol even if the agent runtime is compromised.

### Explicitly Out of Scope (Not Hidden by Network Mixnet)
- Does NOT hide on-chain sender/recipient addresses, calldata, or tBNB amounts once confirmed on BNB Smart Chain (compose with Zama FHEVM or shielded pools for on-chain payload confidentiality).
- Does NOT conceal the operator IP from the Nym entry gateway (the entry gateway sees client IP but cannot read destination hosts or TLS payloads).
- Not designed for ultra-low-latency MEV swaps, grid trading, or bulk uploads (mixnet adds ~1–4s per warm hop).

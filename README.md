# MixGuard BNB

**Metadata-Private BNB Chain Treasury & Autonomous Agent Router over the Nym 5-Hop Mixnet**

Built for the **BNB Privacy Hackathon — Nym Track (`Network Privacy for Wallets, Apps and Agents`)**.

> **Live Interactive Terminal & Browser CSP/Leak-Guard Proof:** https://syk808.github.io/mixguard-bnb/  
> **Official 4-Part Nym Routing Report:** [`ROUTING_REPORT.md`](./ROUTING_REPORT.md)  
> **Live BSC Testnet Contract (`MixGuardTreasury`, chainId 97):** [`0xf7845370e0be0F1eb5FafdD39746BCa46654F5F5`](https://testnet.bscscan.com/address/0xf7845370e0be0F1eb5FafdD39746BCa46654F5F5)  
> **Live Mixnet-Broadcast Heartbeat Tx:** [`0xfde4c0d5...3f5affbc`](https://testnet.bscscan.com/tx/0xfde4c0d555d2ef09d5a12969680f18769afcaff2fb1cf1cb671248143f5affbc) · **Capped Payout Tx:** [`0xcbde1140...de0c2ea3`](https://testnet.bscscan.com/tx/0xcbde11405e3a8690c31eefaa3bf401aa87681c1520ec1ed02090e374de0c2ea3) · **Verified Nym Exit IP:** `77.90.35.18` (`NodeBypassMonitor: PASS`, 0 app sockets)

---

## Problem Statement

On BNB Smart Chain, even when an operator or autonomous AI treasury agent signs transactions locally, every JSON-RPC call (`eth_getBalance`, `eth_call`, `eth_getCode`, `eth_sendRawTransaction`) and market price query reveals the caller's IP address, ISP, geolocation, and timing cadence to RPC providers and passive network observers.

**MixGuard BNB** eliminates network-layer metadata linkage for BNB Chain wallets and treasury agents by routing **all** RPC traffic (`ethers v6` + `viem`), market feeds, and signed transaction broadcasts through an in-process **Nym 5-hop Sphinx mixnet** (`@nymproject/mix-fetch` v3.1.2 / `smolmix`), guarded by:

1. **Fail-Closed MixGuard Firewall (`src/firewall.ts`)** — strict host allowlist, bounded concurrency (`maxConcurrent = 2`, per Nym connection-pool guidance), explicit startup config logging even when privacy is disabled, and zero silent fallback to clearnet on tunnel error.
2. **Dual BNB Chain SDK Transports (`src/bnbClient.ts`)** — both `ethers v6` (`FetchRequest.getUrlFunc` backed by `MixGuardFirewall` + `mixFetch`) and `viem` (`custom` transport backed by `MixGuardFirewall` + `mixFetch`) targeting **BNB Smart Chain Testnet (`chainId 97`)**.
3. **Spend-Capped On-Chain Treasury Contract (`contracts/MixGuardTreasury.sol`)** — enforces per-tx cap, 24h rolling daily cap, emergency pause, and reentrancy protection on BSC Testnet while recording mixnet route-proof hashes (`recordPrivateDispatch` & `executeCappedPayout`) broadcast strictly through Nym.
4. **Defense-in-Depth Bypass Verification (`src/bypassMonitor.ts` + `web/src/leakGuard.ts` + `web/index.html`)**:
   - **Node.js (`net.client.socket` `diagnostics_channel`)**: verifies **0 direct TCP sockets (`PASS`)** during the full `app` phase (running post-app baselines strictly afterward to defeat HTTP Keep-Alive masking) plus a reproducible **negative-control test (`npm run verify:negative`)** proving the detector flags accidental leaks (`CAUGHT_FAIL`).
   - **Browser**: startup fail-closed `window.fetch` / `XMLHttpRequest` leak guard **plus** strict `<meta http-equiv="Content-Security-Policy">` (`connect-src`) deliberately omitting `bsc-testnet-rpc.publicnode.com`, `api.coingecko.com`, and echo IP hosts, with zero third-party font or analytics requests.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    MixGuard BNB Agent / Web Terminal                    │
│  ethers v6 (mixGetUrl)  │  viem (custom mixFetch)  │  Spot Price Feed   │
└─────────────────────────┴─────────────┬────────────┴────────────────────┘
                                        ▼
                  ┌──────────────────────────────────────────┐
                  │  MixGuardFirewall (Fail-Closed + Pool=2) │
                  │  + Node net.client.socket Bypass Monitor │
                  │  + Browser Leak Guard & CSP connect-src  │
                  └─────────────────────┬────────────────────┘
                                        ▼
               ┌────────────────────────────────────────────────┐
               │  @nymproject/mix-fetch v3.1.2 (smolmix WASM)   │
               │  Entry GW (WSS:9001) → 3 Mixnodes → Exit IPR   │
               └────────────────────────┬───────────────────────┘
                                        ▼
         ┌─────────────────────────────────────────────────────────────┐
         │  BSC Testnet (chainId 97) · bsc-testnet-rpc.publicnode.com  │
         │  MixGuardTreasury.sol · USDCMock · Signed Tx Broadcast      │
         └─────────────────────────────────────────────────────────────┘
```

---

## Rubric Alignment (Nym Track)

| Judging Dimension | Weight | Implementation & Verifiable Evidence |
| :--- | :---: | :--- |
| **Network-Flow Coverage** | 30% | 100% of BSC RPC reads (`viem` + `ethers`), contract calls, signed tx broadcasts (`eth_sendRawTransaction`), echo IP, and spot price feeds routed over Nym mixnet; zero third-party CDN/font/analytics clearnet leaks. |
| **Required Routing Report** | 25% | Complete 4-part [`ROUTING_REPORT.md`](./ROUTING_REPORT.md) + live JSON at `web/public/routing-report.json`: outbound flow table, redacted-IP source-IP echo comparison, Node `net.client.socket` `PASS` + negative-control `CAUGHT_FAIL` + Browser CSP block, and 3-run median latency benchmarks across 6 real flows. |
| **End-to-End BNB Functionality** | 25% | Deployed `MixGuardTreasury.sol` on BSC Testnet (`chainId 97`), live `recordPrivateDispatch` & `executeCappedPayout` signed transactions broadcast strictly over Nym mixnet, plus interactive browser terminal with live `@nymproject/mix-fetch` WASM tunnel. |
| **Use of BNB Stack** | 20% | Native BSC Testnet (`chainId 97`), `ethers v6` + `viem` dual RPC integration, Solidity `MixGuardTreasury.sol` (`solc`), live read of official hackathon `USDCMock` (`0xf468c93b4f9c5fc72698d0674b7c5c61ced124dc`), and BscScan Testnet verification links. |

---

## Honest Threat Model

- **Protected:** Operator/agent IP address, ISP, geolocation, and request-timing correlation against BSC RPC providers, market APIs, and passive observers; accidental clearnet fallback via fail-closed firewall, Node socket audit, browser Leak Guard, and CSP enforcement.
- **Not Protected (Out of Scope for Mixnets):** On-chain BSC addresses, calldata, and tBNB values remain public once confirmed on BNB Smart Chain (compose with Zama FHEVM or shielded pools for on-chain payload confidentiality). The Nym entry gateway sees the client IP to accept WebSocket traffic but never sees destination hosts or TLS contents. Not intended for MEV-sensitive swaps, grid trading, or bulk uploads.

---

## Quickstart & Reproducible Verification

Requires **Node.js 22.17.0+, 24.2.0+, or 25+** (required for full `net.client.socket` coverage).

```bash
npm install
npm run compile          # Compile contracts/MixGuardTreasury.sol via solc
npm run typecheck        # TypeScript strict check (tsc --noEmit)
npm test                 # Run 10 unit & security tests (firewall, concurrency, bypass monitor, IP redaction)
npm run verify:negative  # Reproducible negative-control proof (proves monitor flags clearnet bypass as FAIL)
npm run build:web        # Build interactive browser terminal + CSP enforcement into docs/
```

To regenerate live BSC Testnet + Nym 5-hop mixnet proof & [`ROUTING_REPORT.md`](./ROUTING_REPORT.md) (requires a testnet-only `PRIVATE_KEY` funded with free BSC Testnet `tBNB`):

```bash
PRIVATE_KEY=0x... npm run deploy:testnet
PRIVATE_KEY=0x... npm run prove:mixnet
```

## License

MIT — see [`LICENSE`](./LICENSE).

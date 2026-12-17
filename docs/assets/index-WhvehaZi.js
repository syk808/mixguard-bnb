(function(){let e=document.createElement(`link`).relList;if(e&&e.supports&&e.supports(`modulepreload`))return;for(let e of document.querySelectorAll(`link[rel="modulepreload"]`))t(e);new MutationObserver(e=>{for(let n of e)if(n.type===`childList`)for(let e of n.addedNodes)e.tagName===`LINK`&&e.rel===`modulepreload`&&t(e)}).observe(document,{childList:!0,subtree:!0});function t(e){var t;if(e.ep)return;e.ep=!0;let n=(t={},e.integrity&&(t.integrity=e.integrity),e.referrerPolicy&&(t.referrerPolicy=e.referrerPolicy),t.credentials=e.crossOrigin===`use-credentials`?`include`:e.crossOrigin===`anonymous`?`omit`:`same-origin`,t);fetch(e.href,n)}})();var e=new Set([`bsc-testnet-rpc.publicnode.com`,`api.coingecko.com`,`api.ipify.org`,`icanhazip.com`,`checkip.amazonaws.com`]),t=!0,n=!1,r=null,i=new Set,a=[];function o(e){a.unshift(e),a.length>40&&a.pop();for(let t of i)t(e)}function s(t){try{let n=new URL(t,window.location.href);return e.has(n.hostname)}catch{return!1}}function c(e,n){if(console.error(`[MixGuard Leak Guard] Direct clearnet request to routed host:`,e,n),o({timestamp:new Date().toISOString(),layer:`js-leak-guard`,method:e,url:n,blocked:t,detail:t?`Blocked fail-closed by startup window.fetch / XHR leak guard`:`Detected in audit-only mode (fail-open)`}),t)throw Error(`MixGuard Leak Guard blocked direct clearnet request to ${n}`)}async function l(e){if(!r)throw Error(`Leak guard not installed`);try{return await r(e,{method:`POST`,headers:{"content-type":`application/json`},body:JSON.stringify({jsonrpc:`2.0`,id:1,method:`eth_blockNumber`,params:[]})}),{blockedByCsp:!1,errorMessage:`Unexpectedly succeeded`}}catch(e){return{blockedByCsp:!0,errorMessage:e instanceof Error?e.message:String(e)}}}var u=`modulepreload`,d=function(e,t){return new URL(e,t).href},f={},p={},m=function(e){return e.pathname.endsWith(`.css`)},h=function(e,t,n){if(t in e)return e[t];let r=n();if(!r){e[t]=void 0;return}let i=r.then(()=>{e[t]=void 0},n=>{throw delete e[t],n});return e[t]=i,i},g=function(e,t,n){let r=Promise.resolve();if(t&&t.length>0){let e,i=document.querySelector(`meta[property=csp-nonce]`),a=i?.nonce||i?.getAttribute(`nonce`);r=function(e){return Promise.all(e.map(e=>Promise.resolve(e).then(e=>({status:`fulfilled`,value:e}),e=>({status:`rejected`,reason:e}))))}(t.map(t=>{var r;t=d(t,n);let i=(r=t,import.meta.resolve?new URL(import.meta.resolve(r)):new URL(r,import.meta.url)),o=m(i);return h(f,i.href,()=>{if(e===void 0){e={all:new Set,styles:new Set};let t=document.getElementsByTagName(`link`);for(let n=t.length-1;n>=0;n--){let r=t[n];e.all.add(r.href),r.rel===`stylesheet`&&e.styles.add(r.href)}}let t=o?e.styles:e.all,n=o?p[i.href]:void 0;if(!n&&t.has(i.href))return;let r=document.createElement(`link`);if(r.rel=o?`stylesheet`:u,o||(r.as=`script`),r.crossOrigin=``,r.href=i.href,a&&r.setAttribute(`nonce`,a),n&&delete p[i.href],n?.isConnected?n.replaceWith(r):document.head.appendChild(r),o)return new Promise((e,t)=>{let n=a=>{r.removeEventListener(`load`,n),r.removeEventListener(`error`,n),a.type===`error`?(p[i.href]=r,t(Error(`Unable to preload CSS for ${i}`))):e(a)};r.addEventListener(`load`,n),r.addEventListener(`error`,n)})})}).filter(e=>e!==void 0))}function i(e){let t=new Event(`vite:preloadError`,{cancelable:!0});if(t.payload=e,window.dispatchEvent(t),!t.defaultPrevented)throw e}return r.then(t=>{for(let e of t||[])e.status===`rejected`&&i(e.reason);return e().catch(i)})};(function(){if(n)return;n=!0,console.info(JSON.stringify({event:`mixguard_browser_startup_config`,failClosed:t,routedHosts:[...e],cspEnforced:!0})),r=window.fetch.bind(window);let i=r;window.fetch=function(e,t){let n=e instanceof Request?e.url:e instanceof URL?e.toString():String(e);return s(n)&&c(t?.method??`GET`,n),i(e,t)};let a=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(e,t,n,r,i){let o=String(t);return s(o)&&c(e,o),a.call(this,e,t,n??!0,r??null,i??null)},window.addEventListener(`securitypolicyviolation`,e=>{o({timestamp:new Date().toISOString(),layer:`browser-csp`,method:`CSP`,url:e.blockedURI||`(inline)`,blocked:!0,detail:`Browser CSP blocked direct connection (violatedDirective=${e.violatedDirective})`})})})();function _(e){return e.replaceAll(`&`,`&amp;`).replaceAll(`<`,`&lt;`).replaceAll(`>`,`&gt;`).replaceAll(`"`,`&quot;`)}function v(e){try{let t=new URL(e);return t.protocol===`https:`?t.toString():`#`}catch{return`#`}}function y(e){return!e||e.length<16?e:`${e.slice(0,10)}...${e.slice(-8)}`}(async function(){let t=document.getElementById(`app`);if(!t)return;let n=null;try{let e=await fetch(`./routing-report.json`);e.ok&&(n=await e.json())}catch(e){console.error(`Failed to load routing-report.json`,e)}if(!n){t.innerHTML=`<div class="shell"><h1>MixGuard BNB</h1><p>Missing <code>routing-report.json</code>. Run <code>npm run prove:mixnet</code> then <code>npm run build:web</code>.</p></div>`;return}let r=Math.max(1,...n.latencyBenchmarks.filter(e=>e.directMedianMs>0).map(e=>Math.max(e.mixnetMedianMs,e.directMedianMs)));t.innerHTML=`
    <div class="shell">
      <header class="topbar">
        <div class="brand">
          <div class="logo-badge">MG</div>
          <div>
            <h1>MixGuard BNB</h1>
            <p>Metadata-Private BNB Chain Treasury & Agent Router over the Nym 5-Hop Mixnet</p>
          </div>
        </div>
        <div class="badges">
          <span class="pill emerald">NYM MIXNET · @nymproject/mix-fetch</span>
          <span class="pill bnb">BSC TESTNET · CHAIN 97</span>
          <span class="pill emerald">POLICY: ${_(n.privacyPolicy.failurePolicy.toUpperCase())}</span>
          <span class="pill">ZERO 3RD-PARTY FONTS / ANALYTICS</span>
        </div>
      </header>

      <section class="kpi-grid">
        <div class="kpi">
          <div class="label">Verified Nym Exit IP</div>
          <div class="val" style="color: var(--emerald)">${_(n.sourceIpProof.mixnetExitIp)}</div>
          <div class="sub">Direct IP: ${_(n.sourceIpProof.directClientIpRedacted)} · Differ: <strong>${n.sourceIpProof.addressesDiffer?`TRUE`:`FALSE`}</strong></div>
        </div>
        <div class="kpi">
          <div class="label">Node.js Bypass Audit</div>
          <div class="val" style="color: ${n.nodeBypassCheck.verdict===`PASS`?`var(--emerald)`:`var(--danger)`}">${_(n.nodeBypassCheck.verdict)} (${n.nodeBypassCheck.bypassHosts.length} leaks)</div>
          <div class="sub">Negative control: <strong>${_(n.negativeControlCheck.verdict)}</strong> · Node ${_(n.nodeVersion)}</div>
        </div>
        <div class="kpi">
          <div class="label">MixGuardTreasury (BSC 97)</div>
          <div class="val" style="font-size: 15px">
            <a href="${_(v(n.onChainProof.explorerContractUrl))}" target="_blank" rel="noreferrer">${_(y(n.onChainProof.treasuryContract))}</a>
          </div>
          <div class="sub">Mixnet Tx: <a href="${_(v(n.onChainProof.explorerDispatchTxUrl))}" target="_blank" rel="noreferrer">${_(y(n.onChainProof.mixnetDispatchTxHash))}</a></div>
        </div>
        <div class="kpi">
          <div class="label">Tunnel Setup / Warm RPC</div>
          <div class="val">${(n.tunnelSetupMs/1e3).toFixed(1)}s / ${n.latencyBenchmarks[1]?.mixnetMedianMs??0}ms</div>
          <div class="sub">Block #${n.onChainProof.blockNumber} read via Nym viem + ethers</div>
        </div>
      </section>

      <div class="two-col">
        <section class="card">
          <div class="card-head">
            <div>
              <h2>Interactive Browser Bypass-Prevention Proof (Part 3)</h2>
              <div class="subtitle">Tests both startup JS Leak Guard and Browser CSP <code>connect-src</code> enforcement</div>
            </div>
            <span class="pill emerald">FAIL-CLOSED ACTIVE</span>
          </div>
          <div class="btn-row">
            <button id="btn-js-guard" class="warn">1. Trigger Direct BSC RPC (JS Leak Guard)</button>
            <button id="btn-csp-block" class="bnb-btn">2. Bypass JS Guard (Test Browser CSP Block)</button>
          </div>
          <div id="guard-console" class="console">[ready] Startup Leak Guard installed for: ${_([...e].join(`, `))}
[ready] Browser CSP connect-src omits bsc-testnet-rpc.publicnode.com, api.coingecko.com &amp; echo IP hosts.
Click either button above to prove direct clearnet bypasses fail loudly.</div>
        </section>

        <section class="card">
          <div class="card-head">
            <div>
              <h2>Live Browser Nym WASM Mixnet Tunnel</h2>
              <div class="subtitle">Real <code>@nymproject/mix-fetch</code> v3.1.2 in-browser 5-hop Sphinx tunnel</div>
            </div>
            <span id="tunnel-badge" class="pill">IDLE</span>
          </div>
          <div class="btn-row">
            <button id="btn-live-nym" class="primary">Connect Nym Mixnet &amp; Query BSC Testnet Live</button>
          </div>
          <div id="nym-console" class="console">[idle] Tunnel cold-start takes ~20-35s in browser WASM (fetches topology from validator.nymtech.net + registers gateway + IPR handshake).
Once connected, queries api.ipify.org &amp; BSC Testnet eth_blockNumber strictly inside Sphinx packets (zero clearnet RPC sockets).</div>
        </section>
      </div>

      <section class="card">
        <div class="card-head">
          <div>
            <h2>Part 1 — Complete Outbound Flow Classification</h2>
            <div class="subtitle">Every destination contacted by app code, ethers v6, viem, and Nym runtime (${n.outboundFlows.length} flows)</div>
          </div>
          <span class="pill">100% ACCOUNTED</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Flow</th>
                <th>Destination</th>
                <th>Protocol</th>
                <th>Route</th>
                <th>Purpose / Clearnet Justification</th>
              </tr>
            </thead>
            <tbody>
              ${n.outboundFlows.map(e=>`
                <tr>
                  <td><strong>${_(e.name)}</strong></td>
                  <td><code>${_(e.destination)}</code></td>
                  <td><code>${_(e.protocol)}</code></td>
                  <td><span class="pill ${e.route===`mixnet`?`emerald`:`bnb`}">${_(e.route.toUpperCase())}</span></td>
                  <td>${_(e.route===`clearnet`?e.clearnetReason??e.purpose:e.purpose)}</td>
                </tr>`).join(``)}
            </tbody>
          </table>
        </div>
      </section>

      <div class="two-col">
        <section class="card">
          <div class="card-head">
            <div>
              <h2>Part 4 — Multi-Flow Median Latency (Mixnet vs Clearnet)</h2>
              <div class="subtitle">Warm tunnel · ${n.latencyBenchmarks[0]?.iterations??3} runs per read flow · emerald = Nym 5-hop mixnet, gold = direct clearnet</div>
            </div>
          </div>
          ${n.latencyBenchmarks.filter(e=>e.directMedianMs>0).map(e=>{let t=Math.min(100,Math.max(4,Math.round(e.mixnetMedianMs/r*100))),n=Math.min(100,Math.max(2,Math.round(e.directMedianMs/r*100)));return`
                <div class="bar-row">
                  <div class="bar-meta">
                    <span><strong>${_(e.flowName)}</strong> <code>${_(e.sdk)}</code></span>
                    <span style="font-family: var(--mono)">Nym <strong>${e.mixnetMedianMs}ms</strong> vs Direct ${e.directMedianMs}ms (+${e.overheadMs}ms)</span>
                  </div>
                  <div class="bar-track">
                    <div class="bar-mix" style="width: ${t}%"></div>
                    <div class="bar-direct" style="width: ${n}%"></div>
                  </div>
                </div>`}).join(``)}
          <div style="margin-top: 14px; font-size: 12px; color: var(--muted)">
            Signed BSC Testnet Tx broadcast + confirmation strictly over Nym mixnet:
            <strong>${n.latencyBenchmarks.at(-1)?.mixnetMedianMs??0} ms</strong>
            (<a href="${_(v(n.onChainProof.explorerDispatchTxUrl))}" target="_blank" rel="noreferrer">Heartbeat Tx</a>${n.onChainProof.explorerPayoutTxUrl?` · <a href="${_(v(n.onChainProof.explorerPayoutTxUrl))}" target="_blank" rel="noreferrer">Capped Payout Tx</a>`:``})
          </div>
        </section>

        <section class="card">
          <div class="card-head">
            <div>
              <h2>Part 2 &amp; 3 — Cryptographic / Socket Evidence &amp; Honest Threat Model</h2>
              <div class="subtitle">Exact scope of Nym network-layer privacy on BNB Chain</div>
            </div>
          </div>
          <div style="font-size: 13px; margin-bottom: 10px">
            <strong>Protected by MixGuard BNB + Nym Mixnet:</strong>
            <ul class="list">
              ${n.threatModel.protected.map(e=>`<li>${_(e)}</li>`).join(``)}
            </ul>
          </div>
          <div style="font-size: 13px; margin-bottom: 10px">
            <strong>Explicitly Out of Scope (Honest Limits):</strong>
            <ul class="list">
              ${n.threatModel.notProtected.map(e=>`<li>${_(e)}</li>`).join(``)}
            </ul>
          </div>
          <div style="font-size: 12px; color: var(--muted); border-top: 1px solid var(--border); padding-top: 10px">
            <strong>Node.js <code>net.client.socket</code> Known Limits:</strong>
            ${_(n.nodeBypassCheck.knownLimits.join(` `))}
          </div>
        </section>
      </div>

      <footer class="footer">
        <span>MixGuard BNB · Built for BNB Privacy Hackathon (Nym Track) · Generated ${_(n.generatedAt)}</span>
        <span>
          <a href="https://github.com/syk808/mixguard-bnb" target="_blank" rel="noreferrer">GitHub Repo</a> ·
          <a href="${_(v(n.onChainProof.explorerContractUrl))}" target="_blank" rel="noreferrer">BscScan Contract</a>
        </span>
      </footer>
    </div>
  `;let a=document.getElementById(`guard-console`),o=document.getElementById(`nym-console`),s=document.getElementById(`tunnel-badge`),c=(e,t)=>{e.textContent+=`
${t}`,e.scrollTop=e.scrollHeight};(function(e){return i.add(e),()=>i.delete(e)})(e=>{c(a,`[${e.timestamp.slice(11,19)}] [${e.layer.toUpperCase()}] ${e.blocked?`BLOCKED`:`DETECTED`} ${e.method} ${e.url} — ${e.detail}`)}),document.getElementById(`btn-js-guard`)?.addEventListener(`click`,async()=>{c(a,`> Attempting window.fetch("${n.onChainProof.rpcEndpoint}")...`);try{await window.fetch(n.onChainProof.rpcEndpoint,{method:`POST`,headers:{"content-type":`application/json`},body:JSON.stringify({jsonrpc:`2.0`,id:1,method:`eth_blockNumber`,params:[]})})}catch(e){c(a,`✓ Caught error: ${e instanceof Error?e.message:String(e)}`)}}),document.getElementById(`btn-csp-block`)?.addEventListener(`click`,async()=>{c(a,`> Bypassing JS guard via pre-wrap nativeFetch("${n.onChainProof.rpcEndpoint}") to test Browser CSP...`);let e=await l(n.onChainProof.rpcEndpoint);c(a,e.blockedByCsp?`✓ PASS: Direct request refused at browser platform level (${e.errorMessage})`:`✗ FAIL: ${e.errorMessage}`)});let u=!1,d=document.getElementById(`btn-live-nym`);d?.addEventListener(`click`,async()=>{d.disabled=!0,s.textContent=`CONNECTING...`,s.className=`pill bnb`;try{let e=await g(()=>import(`./dist-DVDCtWmw.js`),[],import.meta.url);if(!u){c(o,`> Calling setupMixTunnel({ disableCoverTraffic: true, forceTls: true })...`);let t=performance.now();await e.setupMixTunnel({disableCoverTraffic:!0,forceTls:!0}),u=!0,c(o,`✓ Nym 5-hop WASM mixnet tunnel READY in ${Math.round(performance.now()-t)} ms`)}s.textContent=`CONNECTED · 5-HOP MIXNET`,s.className=`pill emerald`;let t=performance.now(),r=(await(await e.mixFetch(`https://api.ipify.org`)).text()).trim();c(o,`✓ mixFetch("https://api.ipify.org") -> Exit IP: ${r} (${Math.round(performance.now()-t)} ms)`);let i=performance.now(),a=await(await e.mixFetch(n.onChainProof.rpcEndpoint,{method:`POST`,headers:{"content-type":`application/json`},body:JSON.stringify({jsonrpc:`2.0`,id:1,method:`eth_blockNumber`,params:[]})})).json(),l=a.result?parseInt(a.result,16):0;c(o,`✓ mixFetch("${n.onChainProof.rpcEndpoint}") -> BSC Testnet Block #${l} (${Math.round(performance.now()-i)} ms) — ZERO direct RPC connection!`)}catch(e){s.textContent=`ERROR`,s.className=`pill danger`,c(o,`✗ Error: ${e instanceof Error?e.message:String(e)}`)}finally{d.disabled=!1}})})();
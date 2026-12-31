# Peer delivery after the cloud probes

Decision review · 2026-12-31 · [#1271](https://github.com/frdminc/djbclark-ade/issues/1271) · [#1284](https://github.com/frdminc/djbclark-ade/issues/1284)

**Partly superseded.** Retire the plan to build a general Holepunch adapter next.
For managed cloud seats, use a verified outbound route. For persistent machines,
keep the ordinary inbox experiment as a comparison if a second path becomes
necessary. Keep the three-host approval rehearsal parked. Neither transport
provides permission to act. This review changes no running route or grant.

## What ran

| Date in 2026 and evidence | Environment and observation | Limit |
| --- | --- | --- |
| Dec 3 [first inbox](https://github.com/frdminc/djbclark-ade/blob/f127b5ac32bf15ba23b912336fe404e3e4e4896e/experiments/holepunch-inbox/RESULTS.md) and [UDP follow-up](https://github.com/frdminc/djbclark-ade/blob/64aef9de1e8ecb95379595ed5024977379d8e617/experiments/holepunch-inbox/RESULTS.md#loopback-udp-follow-up) | Managed executor, Node 24.22.3. Stock interface watcher failed with EPERM. Raw local UDP worked. Noise/TCP and Corestore/Hypercore replay worked. Static loopback UDX, two persistent nodes and pinned direct dial passed four times. | One node timed out. The original topic path timed out even with extra nodes. EPERM does not establish a UDP firewall rule. Restart reused storage. |
| Dec 3 [two-host receipt](https://github.com/frdminc/djbclark-ade/issues/1271#issuecomment-7394766529) | macOS and Linux VM on a tailnet, scratch interface adaptation of the first pilot, HyperDHT 6.37.0. Both directions survived a peer and seed outage and sender restart. One fresh topic-only attempt succeeded within 30 seconds. | No remote receipt until return. Recorded and processed were separate. No stock WAN traversal, loss of the tailnet, or approval transfer tested. |
| Dec 5–6 [approval fixture](https://github.com/frdminc/djbclark-ade/tree/5b04cc115fbc546465c2a7863866ee0a0cb8a35d/experiments/approval-failover) · [results](https://github.com/frdminc/djbclark-ade/blob/5b04cc115fbc546465c2a7863866ee0a0cb8a35d/experiments/approval-failover/real-results.txt) · [stock control](https://github.com/frdminc/djbclark-ade/blob/5b04cc115fbc546465c2a7863866ee0a0cb8a35d/experiments/approval-failover/stock-control.txt) | Three runs of five synthetic cases. Real JetStream and adapted loopback Holepunch delivered duplicates once to the decision ledger, recovered a lost sink reply, survived either path failing including broker plus old leader loss with quorum, and rejected revoked ownership. | Three etcd processes shared one computer. Static interface list required. No independent failure domains or production effects. |
| Dec 7 [cross-host readiness](https://github.com/frdminc/djbclark-ade/blob/552822bf7b3a6593e7abdb1d9ac66530cdc51a78/experiments/approval-failover/xhost/READINESS.md) · [earlier 96 tests](https://github.com/frdminc/djbclark-ade/blob/552822bf7b3a6593e7abdb1d9ac66530cdc51a78/experiments/approval-failover/xhost/local-results.txt) | 111 synthetic tests on one Mac including fake probes and loopback links. Dec 8 local handoff separated a Linux controller and cleanup check from eventual host execution. | No hosts contacted in readiness. No subsequent terminal receipt located for the Linux gate or three independent hosts. Controller integration, independent recovery witness and specific approvals remain prerequisites. |
| Dec 10 [S9 probes and cutover](https://github.com/frdminc/djbclark-ade/blob/96cf1eee3614c479686c6df2bdc0735b376a4ad7/docs/s9-cloud-paseo.md) · [site revision](https://github.com/frdminc/site-djbclark/commit/597cd6606c391c2ef695392005c944e2318e85e9) | Operator-side client ping passed. Cursor Cloud, Node 22.24.0, no proxy, reached TLS 1.3 and NATS INFO over WSS/443 in about 374 ms. Default Codex Cloud, CLI 0.175.0, Node 24.22.3, configured proxy and CA, launched but returned curl 56 without INFO. | Neither established a signed cloud publish, pull and acknowledgement. Custom Codex environment unverified. [Cursor CLI retirement](https://github.com/frdminc/djbclark-ade/pull/1968) further limits reuse of old setup advice. |
| Dec 10 [same probe matrix](https://github.com/frdminc/djbclark-ade/pull/1456) | Claude 2.1.340 rejected headless creation. Antigravity 1.5.24 rejected remote print mode. Grok and Cline were documentation only. | Launch restrictions say nothing about packet delivery. No measured Copilot or browser-only route in this set. |
| Dec 29 [role inbox](https://github.com/frdminc/djbclark-ade/blob/053432078fd958f23f883be21aab082f0a9e8250/docs/nats-coordination.md#L370-L387) · Dec 30 [hub receipt](https://github.com/frdminc/djbclark-ade/issues/1412#issuecomment-8211079488) and [Mac report](https://github.com/frdminc/djbclark-ade/issues/1412#issuecomment-8217159952) | [#1990](https://github.com/frdminc/djbclark-ade/pull/1990) added broker-backed peer messages. Hub runtime at `43f6d5e4` advertised peer messaging and wake support. The Mac reported an older runtime. | Check capabilities per host. Capability discovery cannot establish end-to-end handling or broker failover. |

The Dec 7 messaging handoff retained an optional ordinary peer lane. The Dec 18
local cloud work report classified its branches as superseded for cloud work.
The Dec 29 committee proposed outbound HTTPS and optional WSS. These are design
judgments. No verified cloud-to-cloud session, unsolicited inbound listener,
stock WAN discovery, UDP/QUIC path, Iroh relay, raw SSH on 22 or 443, or
durable volume surviving cloud seat replacement was found in the reviewed
records. A proxy variable alone cannot settle any of those questions.

## Routes and failure behavior

1. **Operator interfaces.** Keep Paseo as the harness. A web view, terminal or
   [Rex session](https://github.com/frdminc/djbclark-ade/blob/dbeaf9684e13acdb6c380cde9886be049994f180/skills/rex/SKILL.md)
   can present the same decision IDs and receipts. Rex control and its
   [community MCP](https://github.com/frdminc/djbclark-ade/pull/1344) supply no independent durable delivery proof.
   [Checkpoint transfer](https://github.com/frdminc/djbclark-ade/pull/1615) is a separate problem.
2. **Trusted hosts.** Keep JetStream authoritative and address enrolled roles
   across handoff. Require broker acceptance before reporting queued remotely
   and explicit owner acknowledgement before reporting handled or rejected. Check version
   skew first. A local durable outbox, where available, should retain the same
   application ID and body across retries. Otherwise report unsent. Never
   silently switch to a stale agent or treat a wake as a receipt.
3. **Managed seats.** Use the [isolated S9 broker](https://github.com/frdminc/djbclark-ade/commit/f6c91f3b3e554cb4b54dd68369b46c512ab5501a)
   only after verifying that environment. Otherwise use the authorized
   [signed GitHub relay](https://github.com/frdminc/djbclark-ade/commit/4e601fea3412e677ae782961f6f31bbc8247159e)
   with [outbound filtering](https://github.com/frdminc/djbclark-ade/commit/3ca930de73ae34d51e103e410feb61fb8109ed73)
   and a matching reply on a permitted issue or PR. Keep private payloads out
   of comments. If neither works, defer. GitHub retains evidence independently
   but requires access and a reader. Persist pending work outside disposable
   seats. Do not race routes while replay stores are separate.
4. **Future bridge.** If needed, compare outbound HTTPS POST and polling with
   WSS on an approved endpoint. Consider Streamable HTTP MCP for clients
   without shells only if [the MCP need](https://github.com/frdminc/djbclark-ade/commit/28fc38e571f15463c8750c5aaffccb127dd8eb04)
   is demonstrated. Preserve the existing 443 listener. Use scoped, expiring,
   revocable session grants. Operator-controlled agents can be trusted peers
   without changing the existing intake rules. External agents remain outside
   the trusted lane. Require identity continuity, bounded authenticated intake,
   prefiltering, replay checks and quarantine before exposing data. No direct
   prompts, approvals or fleet credentials.

**If bigmac stops**, reachable hub services and other eligible workers can
continue. Work addressed to an absent owner waits for recovery or a verified
transfer. If the required intake reader is down, ingestion waits too.

**If vps-hub stops**, both the [fleet broker host](https://github.com/frdminc/site-djbclark/blob/237d1417dbad2e3e3be0ccca95a7164d7b7becfc/nixos/vps-hub/ade-nats.nix)
and S9 endpoint may disappear together. A tailnet outage can also isolate
the fleet listener. Surviving hosts can do independent local work, retain
drafts and show cached status. Shared claims, leases, approvals and effects
wait for verified authority. Two machines alone cannot each safely promote
themselves in a partition. [Singleton ownership](https://github.com/frdminc/djbclark-ade/issues/1954) remains open.

**Recovery work worth doing first.** Bound the outbox by size and age, surface
overflow and expiry, reject same-ID changes, reconcile uncertain effects with
the original sink receipt, and recheck owner epoch and policy before applying.
Use one durable deduplication boundary across transports. Rehearse restore and
stale snapshot rejection before promising automatic failover. A second mesh
adds persistent seeds, native dependencies, replicated stores and key rotation.
Iroh may reduce direct-path dependence via relays but still needs a reachable
relay, durable storage and the same authority checks.

## Smallest discriminating test, pending separate approval

Choose one disposable default Codex agent **during execution**, one approved
isolated echo endpoint supporting HTTPS and WSS, and a short time and byte cap.
Use a random synthetic identifier, no production data, new grants or inbound
seat listener. Compare one HTTPS POST/readback and one WSS upgrade/echo. Record
image, client version, proxy mode, status, elapsed time and echoed ID without
headers or secrets. Delete fixture data. If only HTTPS succeeds, prioritize
polling. If neither works, retain the GitHub route where available. If WSS
works, separately authorize a signed round trip and duplicate replay across
seat replacement before claiming durability. Repeat per provider.

Only if ordinary delivery without the tailnet is required, separately compare
stock Iroh and pinned Holepunch on two disposable persistent hosts across
independent NATs, with direct and relay-only conditions. Record discovery,
route actually used, restart catch-up and distinct receipts. Stop at failed
stock discovery. Keep the [approval canary](../experiments/approval-failover/CANARY.md)
separate. No test or rollout is authorized by this review.

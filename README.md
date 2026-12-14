# FWArmy

**A self-hosted, end-to-end-encrypted message relay for WArmy — single file, no runtime dependencies, private by default.**

FWArmy is the optional server component of [WArmy](https://github.com/Pondsi/WArmy). When two WArmy clients cannot reach each other directly, FWArmy carries their encrypted envelopes through a small, auditable relay you host yourself.

It is a **relay and rendezvous point, not a storage service**. Message bodies stay in memory for at most 30 seconds and are never written to disk. Persisted state is limited to credential hashes, configuration, counters, message-identity hashes, and encrypted local secrets.

[![Release](https://img.shields.io/github/v/release/Pondsi/FWArmy)](https://github.com/Pondsi/FWArmy/releases)
[![Gitee](https://img.shields.io/badge/mirror-Gitee-red)](https://gitee.com/pondsi/FWArmy)
[![License](https://img.shields.io/badge/license-Pondsi%20Attribution-blue)](./LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-informational)](https://github.com/Pondsi/FWArmy/releases)
[![UI locales](https://img.shields.io/badge/UI%20locales-27-success)](./说明.md)

> 中文说明见 [说明.md](说明.md)。

## Why FWArmy

WArmy is local-first, but friends and colleagues are not always on the same network. FWArmy is the opt-in networking piece:

- **You host it, you own it.** Run it on an always-on machine at home or on a small cloud server. No third-party relay is involved.
- **Private by default.** No analytics, telemetry, or accounts. Optional update checks contact GitHub/Gitee, and public-IP detection contacts public lookup endpoints.
- **Nothing to install.** Release binaries embed their own runtime. No Node.js, administrator rights, or paid certificate is required on Windows, macOS, or Linux.
- **A public IP is the only requirement.** No domain name and no certificate are needed. FWArmy uses a **self-signed certificate by default** and never obtains a trusted one on its own. To use your own certificate, click **Cert file** then **Key file** (left of the auto-restart toggle) and pick them in the file dialog. The server validates the pair and serves it **in addition to** the original certificate — **by default on the phone port 57577 only**. Clients connecting **by hostname** to that port get the new certificate; clients connecting **by IP with a pinned fingerprint keep seeing the original one, byte for byte**, and the relay, expand/F-relay and admin ports keep serving the original certificate **even when the hostname matches**. (Serving it on those ports is possible via `tls.addedCertPorts`, but it breaks every peer that pins by hostname — see below.) Credentials, tunnel pairings and the instance identity are unaffected, and you can add or remove the certificate at any time without restarting. If validation fails, **nothing changes**.
- **Encrypted end to end.** WArmy encrypts message payloads on the client. FWArmy only sees opaque ciphertext and never holds the keys.
- **Explicit trust.** Cross-server forwarding requires configured credentials and pinned TLS fingerprints. Discovery is not authorization.
- **Honest failure.** Offline recipients, rejected messages, expired credentials, and unavailable update sources are reported clearly.

## Quick start

1. Download the latest release for your platform from [GitHub Releases](https://github.com/Pondsi/FWArmy/releases) or the [Gitee mirror](https://gitee.com/pondsi/FWArmy/releases).
2. Run the server. It opens the local admin page automatically.
3. Configure your protocol-compatible client with the relay address, a credential created in the admin page, and the TLS fingerprint. WArmy-side integration is tracked separately.

| Platform | GitHub installer | Gitee installer |
| --- | --- | --- |
| Windows x64 | `irm https://github.com/Pondsi/FWArmy/releases/latest/download/install.ps1 \| iex` | `irm https://gitee.com/pondsi/FWArmy/releases/download/v0.8.43/install.ps1 \| iex` |
| macOS / Linux | `curl -fsSL https://github.com/Pondsi/FWArmy/releases/latest/download/install.sh \| sh` | `curl -fsSL https://gitee.com/pondsi/FWArmy/releases/download/v0.8.43/install.sh \| sh` |

Portable archives are also published on both sites.

![Admin console (English UI)](assets/readme-admin.png)

```
WArmy A ── register / heartbeat / poll ──► FWArmy ◄── relay (queue + forward) ── WArmy B
```

## Requirements

- **OS:** Windows 10/11 x64, macOS (Intel native; Apple Silicon via Rosetta 2), Linux x64.
- **macOS packaging:** a single **x64** package is shipped. Apple Silicon runs it through **Rosetta 2** (macOS prompts to install Rosetta on first use). Native macos-arm64 packages are no longer produced. This is a support-scope change, not a silent default change.
- **Runtime:** none for release binaries.
- **Network:** a reachable address — a public IP is the intended deployment. **A domain name is not required and neither is a certificate**: the default self-signed certificate plus fingerprint pinning works by IP, and the phone port also accepts plaintext `ws://`.
- **Optional build tools:** Node.js 24, pinned build dependencies in `package-lock.json`.

## What it does

- **Presence:** registration, heartbeat, explicit leave, and online lookup.
- **Queued delivery:** bounded in-memory queues with a 30-second TTL; recipients collect envelopes by polling.
- **Trusted forwarding:** offline messages may be forwarded to configured peers, in order, with a bounded attempt budget.
- **Fair use:** per-credential rate limits and request/byte quotas by minute, day, month, and year.
- **Built-in shared credentials:** public credentials are included for out-of-the-box connectivity. They can be disabled or deleted; deletion is remembered.
- **DHT discovery:** peers locate each other without a central directory. DHT never replaces credential or TLS-pin verification.
- **Web tunnel (on by default):** relay opaque encrypted frames between a phone browser and a desktop behind NAT, so the desktop needs no public IP and no port forwarding. FWArmy never parses, queues, or persists the frames and holds no keys.
- **Automatic TLS certificates:** optional ACME mode (Let's Encrypt or Google Trust Services) with HTTP-01 or DNS-01 challenges, automatic renewal, and hot reload. Renewal failure never interrupts the running server.
- **Inbound reachability probe:** ask a peer on the public internet to actually connect, instead of only testing yourself. Fixes false negatives on routers without NAT hairpinning.
- **Automatic updates:** check, download, verify, stage, restart, and roll back from the admin page.
- **Dual-source updates:** GitHub and Gitee are checked in parallel. One working source is enough; two failures show both reasons; the higher valid SemVer wins.
- **Scheduled restart:** optional interval or exact next-restart time, with health-checked handover and fallback.
- **Configuration portability:** export/import a single `.nm` file with credentials, expansion settings, security state, ports, and language. TLS private keys and user certificates are deliberately excluded.

## The admin page

The built-in console supports 27 UI languages and covers:

- **Credentials:** create, rename, limit, pause, revoke, delete, and inspect usage.
- **Ports:** TCP/UDP listeners, live status, pause/resume, and explicit conflict handling.
- **Expansion:** trusted peer credentials, pinned fingerprints, DHT anchors, and advertised addresses.
- **Status:** public IPv4/IPv6, online users, queued messages, throughput, uptime, and tray state.
- **Updates:** dual-source status, selected source, progress, verification, and installation.
- **Auto restart:** interval, approximate duration, next restart, and health-checked handover.
- **Export/import:** configuration backup and migration.

![Port management (English UI)](assets/readme-ports-en.png)

## Web tunnel

The tunnel lets a phone browser reach a desktop application on a machine that has **no public IP and no port forwarding**. It is **enabled by default** since 0.8.13; turn it off on the Web Tunnel page if you do not want this machine to relay for others.

Upgrading from an earlier version migrates a never-customised tunnel config to enabled once. If you had explicitly turned the tunnel off while leaving every other limit at its default, that upgrade turns it back on once — the config cannot distinguish those two cases. Turning it off again after upgrading is preserved across restarts.

FWArmy acts as a **frame pump**, not as a reverse proxy:

```
desktop ──outbound WSS──► FWArmy ◄──ws:// or wss://── phone browser (port 57577)
              (FWArmy blindly relays opaque binary frames both ways)
```

- The desktop dials out and keeps the connection alive, so no inbound port is needed.
- FWArmy **never parses, decrypts, queues, caches, retransmits, or writes the frames to disk**. If either side disconnects, in-flight frames are dropped. Reliability is the client application's job.
- Confidentiality is provided by an application-layer Noise handshake **between the phone and the desktop**. FWArmy holds no keys. Tampering is detectable: a modified frame fails AEAD verification and is rejected by the receiver.
- The phone-side page shell is **not served by FWArmy**. It comes from the client project's own static hosting. A server that also serves the client code could always ship a tampered client, so keeping the two apart is what makes the end-to-end claim real.
- The desktop public key and one-time pairing code travel in the URL **fragment**, which browsers never send to any server.

**What FWArmy can see:** tunnel ID, connect/disconnect times, per-frame byte lengths, traffic volume and timing, and the browser's source IP.
**What FWArmy cannot see:** the pairing code, the desktop public key, session keys, or any content.

Tunnels have their own bounded budget — tunnel count, frame size, per-tunnel and instance-wide traffic caps, idle timeout, TTL, and per-IP connection rate limits with failure bans. **These are accounted separately from message relaying, so a saturated tunnel cannot degrade delivery.**

A frame is capped at 256 KiB by default, so the tunnel is not a file-transfer channel. Use the LAN path for large payloads.

### The phone port: no certificate required

The phone side uses a dedicated port, **57577**. It is added by default, re-inserted at startup if missing, and shown as a read-only reserved row: it cannot be paused, deleted, or made the admin entry, and **force is disabled on it** (force kills whatever holds the port, which on a shared host could be another application).

**Plaintext `ws://` is allowed on 57577 only** (`tls.mobilePlaintext`, default on). Every other port still answers `426 tls-required` for non-loopback plaintext, and plaintext WebSocket upgrades elsewhere are destroyed before the handshake. So the tunnel works **with no certificate at all**:

```
ws://<relay-host>:57577/api/tunnel/peer?tid=<tid>
```

**The bootstrap page must then be served over `http://`.** Browsers block `ws://` from an `https://` page as mixed content — the server allowing it is not enough. If the page is `https://`, the relay must be `wss://` with a certificate the browser trusts.

### Adding a certificate (optional, additive)

Click **Cert file** then **Key file**, left of the auto-restart toggle, and pick them in the file dialog. The server validates the pair (parse, key match, expiry, size, and that it carries a DNS name). On success the certificate is served **in addition to** the original one, **by default on the phone port 57577 only**:

| How the client connects to an enabled port | Certificate it gets |
| --- | --- |
| **By hostname** (TLS SNI matches the added certificate) | the added certificate |
| **By IP / no SNI** | the original one, **fingerprint unchanged** |

**Why only the phone port by default.** Browsers and native clients both connect by hostname and send the same SNI, so the server cannot tell them apart. The phone port's clients are browsers, which do not pin fingerprints, so changing the certificate there is safe. **Relay (59599) and expand/F-relay (58588) clients pin by hostname** — the built-in peers are hostnames such as `dht2.numumu.com` — so serving them a different certificate causes `tls-fingerprint-mismatch`. Those ports are therefore left alone.

To use the added certificate on other ports, set `tls.addedCertPorts` explicitly. The server then **warns** that hostname-pinned peers on those ports will fail verification and must re-pin or switch to `verify` (hostname + system CA). **That step cannot be invisible to existing pinned clients**: a pin is the client's trust anchor, and a server cannot rotate it unilaterally.

Credentials, tunnel pairings and the instance identity are unaffected. Selection happens per handshake, so you can add or remove the certificate at any time without restarting and without disturbing established connections. **Remove cert** appears once one is added. A self-signed upload is reported as self-signed — it is not presented as trusted.

**Wildcard certificates are supported** (`*.example.com`): per RFC 6125 they match **exactly one label** — `a.example.com` matches, `a.b.example.com` does not. Whether the bare domain matches depends on whether the certificate also carries it as an exact name.

The phone port can also be given its **own** certificate (`tls.mobileCertFile` / `tls.mobileKeyFile`), leaving the main certificate untouched.

### About ACME

ACME remains available but is **opt-in**; a domain is not required to run FWArmy. Note that switching the **main** certificate to ACME changes its fingerprint, and **every renewal changes it again**, so peers that pinned it must move to domain + system CA verification. The additive certificate above does **not** have this problem, because the main fingerprint never changes.

Peer certificate changes are visible immediately: the identify call is trust discovery and always uses a **fresh connection**, because a reused keep-alive connection keeps the certificate negotiated at handshake time and would keep reporting an outdated fingerprint after the peer rotates. The pin-verified data path already opens a fresh connection and compares strictly.

## Update rules

FWArmy treats update metadata as untrusted input:

1. Query GitHub and Gitee in parallel with timeouts and bounded redirects.
2. Ignore drafts, prereleases, malformed SemVer, and releases without the current platform artifact.
3. If exactly one source works, use it silently. If both advertise the same version, keep the other source as a download fallback.
4. If both fail, show `GitHub: <reason>; Gitee: <reason>` and keep the current version.
5. If both succeed with different versions, keep only the higher SemVer and discard the lower release's notes and assets.
6. If both advertise the same version with conflicting artifact names, sizes, or hashes, stop and report a source conflict.
7. Download with a hard byte ceiling, verify size and SHA-256, inspect archive entry types, reject links/devices/path traversal, then stage atomically. Each source gets one bounded attempt: 15s to connect, 12s without progress, a 20s low-throughput check (24KB/s), and a 120s total budget. A stalled or slow GitHub source therefore falls back to the same-version Gitee artifact in seconds instead of blocking for 30 minutes.
8. Restart only after queue drain; health-check product, version, and data-directory identity. Roll back the binary and approved companion files if the new process is unhealthy.

Release assets currently carry SHA-256 checksums from the same release infrastructure. **Independent manifest signing is not implemented yet**; dual-source agreement reduces single-source risk but is not a substitute for a signing key held outside the release infrastructure.

## Security model

- **End-to-end encrypted content.** WArmy encrypts payloads with X25519 + HKDF + AES-256-GCM before sending. FWArmy handles only opaque ciphertext and cannot read message bodies, even if the relay is compromised.
- **Transport:** TLS 1.2+ with self-signed certificates and fingerprint pinning by default. Pin mode verifies the certificate before sending credentials; user-cert mode uses system CA and hostname verification.
- **Authentication:** bearer credentials; only SHA-256 hashes are stored. Plaintext is shown once at creation.
- **Abuse control:** per-credential quotas with in-flight reservation, connection caps, request/header/handshake timeouts, first-byte Slowloris protection, and a global in-flight body budget.
- **Replay protection:** a message identity may pass at most twice within 24 hours; later occurrences are dropped and blacklisted by message identity.
- **Anti-forgery:** forwarded messages carry an Ed25519 origin signature over canonical fields. A source public key is pinned only after its signature verifies.
- **Discovery integrity:** DHT query results must match the requested fingerprint; client-locator records must bind the advertised relay to the record signer. Anchor-first direct lookup remains available when the routing table is stale or unreachable.
- **Admin isolation:** loopback-only IP, Host, Origin, and Fetch Metadata checks. Do not expose the admin port to the internet.
- **Secrets at rest:** outbound expand credentials and identity private keys are encrypted with AES-256-GCM under the local secret key.
- **No message logging:** logs omit bodies, credential plaintext, and query strings; public health and identify output omit local certificate paths.
- **Tunnel frames stay opaque:** the frame pump neither decrypts nor stores frames, and tunnel budgets are accounted separately from message relaying.
- **Probe endpoint is not a general scanner:** it contacts one fixed path, requires credentials, requires the caller to state the expected identity public key, connects only to the already-validated resolved IP (no DNS rebinding), refuses loopback/private/link-local/cloud-metadata/CGNAT targets and ports below 1024, and is rate limited with a global concurrency cap. It is still, by nature, a limited open-port oracle — that cannot be designed away, only bounded.

## Performance and resource bounds

FWArmy is a single event-driven process designed to stay responsive under large credential and presence sets:

- O(1) credential-hash lookup for inbound expand authentication.
- Incremental global counters, queue counts, and queue-byte accounting.
- Cached credential ordering; pagination no longer re-sorts the full credential set on every request.
<li><b>Tunnel signature dual-stack (pqc/1).</b> Besides Ed25519 a client may carry agentPubPq/sigPq (ML-DSA-65, base64url). All three signature sites share one decision: when both are present and this host supports ML-DSA, the PQ signature is verified first and a PQ failure rejects outright - it never falls back to Ed25519, since that would let an attacker downgrade by invalidating the PQ signature. Fallback happens only when the host lacks ML-DSA. PQ and classic public keys are stored side by side and both are bound to the tid on renew. The admin view reports sigAlgByCred/sigAlgTotals per credential (not per IP, which is the rate-limit dimension), counting only successful verifications. Until clients adopt it the live path remains classic; no post-quantum claim is made.</li>
- Coalesced DHT publishes per target, preventing registration bursts from creating overlapping RPC storms.
- **DHT publishing recovers across restarts.** The publish sequence is in-memory, so a restart used to renumber from zero while peers still remembered the higher value and rejected every later publish through the anti-rollback check — permanently, once the record TTL expired and a query could no longer retrieve it. Rejections now carry the peer's seen value; the publisher jumps above it, re-signs and retries once. This matters because the public anchor restarts on a schedule.
- DHT bootstrap skips the node's own address/port and probes up to four anchors in parallel, avoiding NAT-hairpin stalls.
- **Outbound DHT fails over across listening UDP ports.** Listening on several ports is reachability redundancy, but every outbound RPC used to go through the first node only. When a middlebox drops replies addressed to that source port, the whole DHT client went silent (`rpcSent == rpcTimeout`) while a perfectly working socket on another port sat unused. Outbound now picks a node with proven reachability, tries the others on failure, and remembers which one worked. Measured on a real device: source port 443 received no replies while 62666 and ephemeral ports did, with no firewall block rule present.
- **The ML-DSA migration criterion survives restarts.** The criterion is 14 consecutive days at 100% PQ, but the algorithm counters were in-memory only, and the public anchor restarts on a ~25-hour schedule — so the window could never accumulate. Counters and per-UTC-day buckets now persist to `tunnel-sigalg.json` in the data directory. `/api/admin/tunnels` exposes `migration` with a per-credential `streakDays`. A day counts only when it had PQ verifications and zero classic ones (an idle day is not 100% PQ), and only completed days count — today is reported separately. Test credentials must be excluded via `tunnel-config.migrationExcludeCreds`, because end-to-end acceptance deliberately exercises classic and bad-signature controls. An abrupt kill can lose up to 5 seconds of counts (write debounce); graceful shutdown flushes first. An empty eligible set must not start the clock: when every credential with traffic is excluded, `eligibleCreds=0`, `startable=false` and `minStreakDays=null` — not 0, which would read as "the streak keeps resetting" when there is simply no data. Excluded credentials are still counted and displayed. `migrationStartDayUtc` sets a floor: the criterion is the first *complete* UTC day after all conditions hold, and when they held is a cross-party fact the product cannot infer. Without a floor the conditions-met day itself gets counted (measured: one day too many). Days before it are excluded from the streak, and `migration.startDayUtc` exposes it so both sides read the same number instead of subtracting by hand. Empty means no floor; malformed or time-bearing values normalize to empty.
- **PQ public-key binding rides the same path as `boxSig`.** `register` accepts `kemPub` / `dsaPub` / `pqBindSig`, verifies the binding once at entry with the sender's `did` key, stores the three fields verbatim, and `lookup` returns them byte-for-byte — never re-signed, empty strings when absent. Entry verification is hygiene, not a guarantee: a malicious relay can lie at lookup, so the client must verify itself. Structural checks run before any signature work: the three fields are one unit (any non-empty proper subset is rejected), and exact decoded lengths / encodings are enforced so a truncated payload is not reported as a cryptographic failure. Rejections use a **dedicated `bad-pq-bind-sig` code** so a client can tell "old relay does not support this" (200, empty lookup) from "new relay rejected my signature" — otherwise a fallback would silently drop the user to classic binding. PQ payloads are ~4.3 KB per registration versus ≤128 characters for `boxSig`, so they get their **own cap** (`FWARMY_PQ_REN_MAX`, default 20000 ≈ 86 MB) with LRU eviction of the payload only, keeping the registration and its queue intact.
- **Admin table headers were rendering as loose text.** Nine tables built their header row from plain strings instead of `<th>` cells, so the browser hoisted the labels out of the table and they piled up after the rows — no column names above the numbers. Fixed, and the three usage summaries now carry a visible legend explaining how each column is computed. Byte units scale from `B` all the way to `QB` (at 1 GB/s for a thousand years you would reach roughly 31 EB, so the headroom is many orders of magnitude), counts scale to 万/亿/万亿 (K/M/B/T in English), and hovering any number shows the exact value.
- **Only lists whose row count varies are height-bounded.** Blacklist, credentials, DHT contacts, ports, tunnels and expand peers get `72vh/760px` with scrolling; the fixed-row usage summaries keep their natural height. The DHT contacts table renders 120 rows at a time and appends on scroll, so a large routing table cannot build all its DOM at once.
- **Envelope version counting is self-reported, not measured.** The relay never parses envelopes for routing; `envVersionClaimed {v1,v2,unparsed}` only reads the claimed `v` for statistics and never affects delivery. The view labels it as client-self-reported and unverified. Old clients cannot claim v2, so "zero v1" is not masked; a false v2 claim would only advance deprecation, which still needs both sides' confirmation and the owner's approval.
- **A day also needs real frame traffic, not just handshakes.** `noteSigAlg` is wired only at the three tunnel handshake points (open / renew / agent), so a client that merely kept a tunnel open could accrue a full 14-day streak without ever sending a message — the streak would prove keepalive used PQ, not that the channel was in use. A day now also requires `framesPq >= migrationMinFramesPerDay` (**default 1**, `0` disables) **and frames in both directions** (`framesPqIn > 0 && framesPqOut > 0`) — a one-way stream is not a usable message channel, and a total alone can be gamed by sending one message a day. Frames are attributed by the tunnel's most recent successful verification, so frames on a classic-established tunnel count as `framesEd` and cannot substitute. **Boundary: the relay pumps frames blindly and cannot tell whether a frame's payload is PQ-protected** — that is the client's end-to-end layer. `framesPq` therefore means "frames relayed on a tunnel whose handshake used ML-DSA", a proxy for the channel being in use, **not a message-level PQ proof**, and `streakDays` is still not "migration complete". The view states this in `framesSemantics`. **The metric is named for what it proves**: `metricName: "tunnel-pq-consecutive-days"`, with `notThisMetric` listing what it does not support (message-channel migration, third-party adoption, full-link post-quantum). Aligning the name with the goal prevents misreading better than tuning thresholds.
- Local DHT service/locator records have a 30-minute TTL plus LRU key/byte caps; offline locator bookkeeping is pruned.
- DHT contacts learned only from a peer's reply are kept unverified: they are never re-advertised, expire after 10 minutes, and cannot evict a directly observed node from a full bucket. Record timestamp tolerance is derived from the record TTL so a record cannot be stored yet rejected as stale.
- The **builtin public credentials** pass a per-IP token bucket first (half the credential budget, standard `429` with `Retry-After`/`RateLimit-*` headers), because one source could otherwise exhaust the network-wide shared budget. Credentials you create yourself are exempt. Per-minute limits are capped at **10000**; values configured above that fall back to the global default on load (they are not clamped).
- The **online table** has a hard cap of **100,000** entries. Registering a new source when the table is full evicts the least-recently-seen entry instead of growing without bound; `/api/admin/stats` exposes `presence.entries` / `presence.max` / `presence.evicted`. Idle entries are still cleared after 10 minutes, so the cap is a worst-case backstop rather than the normal operating point.
- A session hint (addition) is signed by the relay that attaches it, because the origin signature does not cover it. **`poll` returns five same-order, equal-length arrays: `envelopes`, `msgIds`, `additions`, `additionMeta`, `originMeta`.** The canonical string is `fwarmy-add|v1|msgId|by|sha256hex(addition)`, so a client cannot verify a hint without the `msgId`; and the relay must not inject that field into the envelope, because the envelope is the sender's payload and is covered by the origin signature's `sha(envelope)`. Before 0.8.32 `poll` returned only three arrays and no `msgId`, which made client-side verification impossible — every hint had to be treated as invalid, defeating the only defence against a malicious operator. Found by joint testing with WArmy and fixed in 0.8.32. **The same gap existed one layer up and is now fixed:** the origin canonical `fwarmy-msg|v1|msgId|origin|to|createdAt|sha(envelope)` needs five inputs, but the queue entry kept only `msgId`, so a forwarded message arrived with its origin signature verified by the relay yet unverifiable by the recipient. `originMeta[i] = {origin, originPub, originSig, to, createdAt}` now ships those inputs; locally delivered messages have no origin signature and carry `null`. Verified by reconstructing the canonical from poll fields alone, with negative controls on `originSig`, `createdAt` and `originPub`. An unsigned or malformed hint is dropped and the message still delivers. Verification is **layered**: if the signer is a peer whose identity this relay has pinned, only that pinned key is accepted and the key carried in the message is ignored; otherwise it falls back to the supplied key and counts an `additionUnpinned` audit event. A hint claiming to be signed by this relay itself is always rejected. Requiring a pinned identity for every signer would drop hints on the common F-relay direction (others connect to us, so they are not necessarily our outbound peers) and break the feature. **Out of the box:** the two factory built-in peers are identified automatically at startup over their **factory-pinned TLS fingerprint**, so their identity keys are pinned without any operator action and impersonating them is blocked on a fresh install. This costs one read-only `identify` call per built-in peer (no nonce, no credential sent), retried with backoff while a peer is unreachable; it never blocks startup. The pin is never downgraded to "inspect" for this call: a fingerprint mismatch means no identity is recorded. Peers you add yourself are still pinned only when you click **Identify peer** — FWArmy does not silently pin a stranger. Changing a peer's address or port clears its recorded identity, because the anchor was fetched from the old endpoint and would otherwise be stale. If a built-in peer's factory fingerprint changes (it was redeployed), the stored identity is cleared and re-pinned the same way. If a built-in hostname resolves back to this instance (you are that public anchor, or NAT hairpinning), no identity is recorded — a relay never pins itself as a peer. **Residual risk:** an unknown signer can still self-sign, and a malicious direct upstream is already trusted by the next hop; immunity against an arbitrary operator needs client-side verification against the client's own relay.
- A DHT contact is dropped only after **three consecutive** RPC failures; one success clears the streak, and a dropped contact re-enters the table as soon as it is directly observed again. A single lost UDP packet therefore no longer evicts a healthy node.
- Signed peer identification (`/api/expand/identify?nonce=…`) is rate limited per source IP (30/min, `429 rate-limit`), because it makes the instance sign attacker-chosen input. Unsigned identification, which is what the admin page uses, is unaffected.
- `addition-audit.log` is genuinely truncated (chain root re-seeded with a `gen` line) past 200,000 lines; statistics for deleted credentials expire after 400 days. The log stream reopens by itself after a write error instead of going silent for the rest of the process lifetime, and `/api/admin/stats` exposes `logging.dropped` / `logging.streamOpen` so a stalled log is visible.
- Admin statistics cache only the expensive credential page; totals, queues, security, and update status stay live, with a bounded page cache.
- Exact 60-second DHT per-source windows with a global source-table cap.
- Bounded queues, logs, request bodies, connections, and update downloads; log rotation closes and reopens the active stream.

A local 100,000-credential benchmark measured credential pagination at roughly **5 ms median / 6 ms p95** and admin statistics at **17 ms median / 40 ms p95**. A **six-hour soak under continuous relay traffic** (2,149 deliveries, all accepted) kept resident memory within a **272–303 MiB** band, with event-loop latency at **15.5 ms median / 16.2 ms p95 / 16.7 ms p99**. Memory drift measured across three long runs (60 min, 65 min, 6 h) was **−2.7, −3.3 and +2.6 MiB/hour** — small against the band and inconsistent in sign.

That ambiguity has since been resolved by measuring **live objects instead of RSS**. A 90-minute run at the same 100,000-credential scale, taking V8 heap snapshots after forced garbage collection and comparing a loaded instance against an idle control, found live heap essentially flat (**186.34 → 186.83 MiB, +0.26%**), while RSS was 514–518 MiB — roughly **64% of RSS was uncollected garbage and allocator slack**, which is why the RSS slopes were noisy. The only object classes growing linearly were attributed by difference-in-differences to the replay-deduplication map, which has a hard cap of 50,000 entries and hourly pruning; at a measured ~133 bytes per entry its worst case is about **6.4 MiB**. **No unbounded leak was found.** Eviction at the cap was not directly observed (reaching it takes about six days at that traffic rate), so the bound rests on the source-level cap plus the measured per-entry cost.

Over the public internet, a 40-round 8 KiB relay/poll exchange against a real public anchor measured **relay 182 ms median / 1212 ms p95 / 1242 ms p99** and **poll 176 / 1286 / 1598 ms**, with all 40 messages delivered. Each request opened a fresh TLS connection, so the tail reflects handshakes rather than steady-state throughput. Loopback figures are two orders of magnitude lower and must not be quoted as public-network performance. These are local synthetic measurements, not a guarantee for every network or hardware profile.

## FAQ

**Can FWArmy read my messages?** No. WArmy encrypts payloads before sending; the relay has no decryption keys.

**Does FWArmy store messages?** No. Envelopes live in memory for at most 30 seconds and are never written to disk.

**What happens if the recipient is offline?** The sender receives an honest offline/refused result after bounded forwarding attempts. Nothing is silently queued on disk.

**What happens if one update mirror is down or slow?** The other source is used silently. A source that stalls, stays below 24KB/s after the 20-second check, or exceeds its 120-second budget is abandoned promptly. If both fail, the admin page shows both reasons.

**Will updates delete my configuration?** No. Updates replace program files and approved companion files; the data directory is preserved. In-memory queues are cleared during restart.

**Can the server read what goes through a Web tunnel?** No. Tunnel frames are encrypted end to end between the phone and the desktop; FWArmy relays them blindly and holds no keys. It does see connection times, frame sizes, and traffic volume. FWArmy deliberately does not serve the phone-side page shell — serving the client code and the relay from the same process would let whoever runs that process hand out a tampered client. **That separation is a necessary condition, not a proof of immunity**: it only helps if the shell is hosted somewhere the relay operator cannot write, and the real-phone end-to-end path has not been verified yet.

**Why does my phone browser fail to connect while the desktop client works?** Browsers reject an untrusted certificate silently on `wss://` — there is no "proceed anyway" prompt. Native clients can pin a self-signed fingerprint; browsers cannot. Either use plaintext `ws://` on the phone port with an `http://` bootstrap page (no certificate needed), or add a certificate the browser trusts — the additive **Cert file / Key file** upload is the recommended way, since it leaves the original fingerprint untouched on every other port. ACME remains available as an opt-in mode but requires a domain name.

**The Windows installer reported "installed binary cannot run", yet FWArmy is installed.** Releases up to 0.8.24 shipped `install.ps1` containing a non-ASCII comment in BOM-less UTF-8. Windows PowerShell 5.1 decodes that as ANSI/GBK, and the mis-decoded bytes can swallow the next line — so the post-install check ran against a null process and reported failure even though the install had succeeded. This was reproduced on a plain ASCII path, so it is not a SmartScreen or antivirus race. 0.8.25 makes every shipped Windows script ASCII-only, enforces it with a packaging gate, and retries the check. If you hit this on an older release, the install is fine: run `FWArmy.exe` from the install folder, or re-run the current installer.

**Is this production-ready?** It is designed for self-hosted production use and is continuously tested, but no software is "unhackable." Review the security model, keep the host patched, and do not expose the admin plane.

## Documentation and license

- [说明.md](说明.md): complete Chinese manual.
- [LICENSE](LICENSE): **Pondsi Attribution License** — commercial use, modification, and distribution are allowed; the only condition is visible attribution to **Pondsi**.
- [SPONSORS.md](SPONSORS.md): support the project.
- [GitHub Issues](https://github.com/Pondsi/FWArmy/issues): bug reports and feature requests.

Author: Pondsi · https://github.com/Pondsi/FWArmy · https://gitee.com/pondsi/FWArmy

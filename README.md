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
- **Encrypted end to end.** WArmy encrypts message payloads on the client. FWArmy only sees opaque ciphertext and never holds the keys.
- **Explicit trust.** Cross-server forwarding requires configured credentials and pinned TLS fingerprints. Discovery is not authorization.
- **Honest failure.** Offline recipients, rejected messages, expired credentials, and unavailable update sources are reported clearly.

## Quick start

1. Download the latest release for your platform from [GitHub Releases](https://github.com/Pondsi/FWArmy/releases) or the [Gitee mirror](https://gitee.com/pondsi/FWArmy/releases).
2. Run the server. It opens the local admin page automatically.
3. Configure your protocol-compatible client with the relay address, a credential created in the admin page, and the TLS fingerprint. WArmy-side integration is tracked separately.

| Platform | GitHub installer | Gitee installer |
| --- | --- | --- |
| Windows x64 | `irm https://github.com/Pondsi/FWArmy/releases/latest/download/install.ps1 \| iex` | `irm https://gitee.com/pondsi/FWArmy/releases/download/v0.8.4/install.ps1 \| iex` |
| macOS / Linux | `curl -fsSL https://github.com/Pondsi/FWArmy/releases/latest/download/install.sh \| sh` | `curl -fsSL https://gitee.com/pondsi/FWArmy/releases/download/v0.8.4/install.sh \| sh` |

Portable archives are also published on both sites.

![Admin console (English UI)](assets/readme-admin.png)

```
WArmy A ── register / heartbeat / poll ──► FWArmy ◄── relay (queue + forward) ── WArmy B
```

## Requirements

- **OS:** Windows 10/11 x64, macOS (Intel or Apple Silicon), Linux x64.
- **Runtime:** none for release binaries.
- **Network:** one reachable address. A public IP, cloud server, or home network with port forwarding all work.
- **Optional build tools:** Node.js 24, pinned build dependencies in `package-lock.json`.

## What it does

- **Presence:** registration, heartbeat, explicit leave, and online lookup.
- **Queued delivery:** bounded in-memory queues with a 30-second TTL; recipients collect envelopes by polling.
- **Trusted forwarding:** offline messages may be forwarded to configured peers, in order, with a bounded attempt budget.
- **Fair use:** per-credential rate limits and request/byte quotas by minute, day, month, and year.
- **Built-in shared credentials:** public credentials are included for out-of-the-box connectivity. They can be disabled or deleted; deletion is remembered.
- **DHT discovery:** peers locate each other without a central directory. DHT never replaces credential or TLS-pin verification.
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

## Performance and resource bounds

FWArmy is a single event-driven process designed to stay responsive under large credential and presence sets:

- O(1) credential-hash lookup for inbound expand authentication.
- Incremental global counters, queue counts, and queue-byte accounting.
- Cached credential ordering; pagination no longer re-sorts the full credential set on every request.
- Coalesced DHT publishes per target, preventing registration bursts from creating overlapping RPC storms.
- DHT bootstrap skips the node's own address/port and probes up to four anchors in parallel, avoiding NAT-hairpin stalls.
- Local DHT service/locator records have a 30-minute TTL plus LRU key/byte caps; offline locator bookkeeping is pruned.
- Admin statistics cache only the expensive credential page; totals, queues, security, and update status stay live, with a bounded page cache.
- Exact 60-second DHT per-source windows with a global source-table cap.
- Bounded queues, logs, request bodies, connections, and update downloads; log rotation closes and reopens the active stream.

A local 100,000-credential benchmark measured credential pagination at roughly **5 ms median / 6 ms p95**, admin statistics at **17 ms median / 40 ms p95**, and event-loop latency at **16.2 ms p95**. A five-minute soak increased RSS by about **37 MiB**. These are local synthetic measurements, not a guarantee for every network or hardware profile.

## FAQ

**Can FWArmy read my messages?** No. WArmy encrypts payloads before sending; the relay has no decryption keys.

**Does FWArmy store messages?** No. Envelopes live in memory for at most 30 seconds and are never written to disk.

**What happens if the recipient is offline?** The sender receives an honest offline/refused result after bounded forwarding attempts. Nothing is silently queued on disk.

**What happens if one update mirror is down or slow?** The other source is used silently. A source that stalls, stays below 24KB/s after the 20-second check, or exceeds its 120-second budget is abandoned promptly. If both fail, the admin page shows both reasons.

**Will updates delete my configuration?** No. Updates replace program files and approved companion files; the data directory is preserved. In-memory queues are cleared during restart.

**Is this production-ready?** It is designed for self-hosted production use and is continuously tested, but no software is "unhackable." Review the security model, keep the host patched, and do not expose the admin plane.

## Documentation and license

- [说明.md](说明.md): complete Chinese manual.
- [LICENSE](LICENSE): **Pondsi Attribution License** — commercial use, modification, and distribution are allowed; the only condition is visible attribution to **Pondsi**.
- [SPONSORS.md](SPONSORS.md): support the project.
- [GitHub Issues](https://github.com/Pondsi/FWArmy/issues): bug reports and feature requests.

Author: Pondsi · https://github.com/Pondsi/FWArmy · https://gitee.com/pondsi/FWArmy

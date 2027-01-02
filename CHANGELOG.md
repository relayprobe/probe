# Changelog

All notable changes to `relayprobe` (formerly `tempophone-probe`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.1] - 2027-01-02

### Security
- A hostile TURN server could make the probe connect to any public host and port by answering `300 Try Alternate` with an `ALTERNATE-SERVER` of its choosing (only private and reserved ranges were refused); over TCP/TLS the result revealed whether that port accepted a connection. Embedders can now restrict every server-supplied destination:
  - `turn.Options.AlternatePorts` — the only ports a redirect may name (empty = any). It does not apply to the relayed address.
  - `turn.Options.ServerSuppliedGuard func(ctx context.Context, addr netip.AddrPort) error` — called with the check's context; vets the `ALTERNATE-SERVER`, the relayed address (`XOR-RELAYED-ADDRESS`) and the address the relay test's peer socket sends its Binding to (the alternate's IP after a redirect), before anything is dialled or sent to them. nil = no extra restriction. The guard sees each address unmapped; for the IPv6 transition forms netguard decodes (6to4, NAT64 `64:ff9b::/96`, IPv4-compatible — reachable only for a private target with `AllowPrivate`) it is also asked about the embedded IPv4, and refusing either refuses the address. SIIT `::ffff:0:0/96` and NAT64 network-specific prefixes are not decoded.

  A refused address is never contacted. A refusal by these options is the probe's own choice, so it never grades the check down: the redirect is not followed (or the relay test not run) and the step is `INCONCLUSIVE` (healthy), with distinct messages for a port not allowed and an address refused; the guard's error text is never shown. A refused peer-Binding address only skips that Binding. Both run after the built-in private/reserved-range check, never instead of it; its refusals stay `BLOCKED` (down). Defaults (and the CLI) are unchanged.
- An `ALTERNATE-SERVER` or relayed address with port 0 is refused as `MALFORMED` (down) instead of being dialled.
- `netguard.EmbeddedIPv4` exposes the embedded-IPv4 decoder for embedders writing their own policy.

## [0.4.0] - 2026-12-30

Verdicts now say what they verified, and a credentialed TURN check proves media
actually flows through the relay.

### Verdict changes customers will see
- TURN Allocate errors that were warn become **down** (403, 442, 508, 401/441 after credentials, timeouts, malformed replies). 486 (quota reached) stays warn.
- SIP 404/405 and other 4xx (and 3xx, 6xx, 501): warn → **healthy** (`reachability`: the server is alive and speaks SIP). 5xx other than 501 and no final response stay down.
- Credentialed TURN where media does not flow: healthy → **down** (when the probe's network is trusted and the test had a fair time window; otherwise healthy with `coverage: allocation` and an "inconclusive" note). It is always inconclusive when the peer address could only be guessed (the local route IP, e.g. the IPv6→IPv4 fallback), when too little of the timeout was left, or when the check was cancelled, even with `--trust-network`.
- Open relays (an unauthenticated Allocate succeeds): healthy → **warn**; the allocation is released after the check (immediately when no credentials are given).
- A TURN redirect that redirects again is **warn** (only one redirect is followed).

### Added
- `coverage` on every result: `reachability`, `allocation`, `relay` or `full`; omitted when `status` is `unknown`.
- Relay round-trip with credentials: the probe is its own peer, sends a random token through the relay and its peer socket answers with its own random token (`Relay Permission`, `Relay Round-trip` steps); `relay_rtt_ms` (omitted unless measured; a loop under 1 ms is reported as 1).
- `Options.TrustPeerNetwork` / CLI `--trust-network`: declare that this host has unrestricted UDP, so a failed round-trip is reported as down rather than inconclusive.
- `addresses` (items `ip`, `status`, `message`; omitted when only one address was probed): up to 4 resolved addresses are probed (IPv4 first; IPv6 skipped with a note when there is no route). Some failing → warn, all failing → down.
- `duration_ms`: the wall time of the whole check (what `total_rtt_ms` used to be).
- Every successful Allocate is released (Refresh `LIFETIME=0`) in a `Release Allocation` step; an unanswered authenticated Allocate over UDP is followed by one blind release.
- SIP: matched final responses only (1xx skipped; Via branch/Call-ID/CSeq checked), Timer A retransmission, SRV lookup (`relayprobe sip <host>` without a port), bounded reads, `rport` Via.
- TLS inspection reports expiry and the failure reason (expired, unknown authority, hostname mismatch).
- New status value **`unknown`**: used only when nothing could be tested from this probe (e.g. every address unroutable). Not a failure; exit code stays 0.
- Integration tests against a real coturn (`go test -tags=coturn`) and a `coturn` CI job.

### Changed
- `total_rtt_ms` now means the protocol round-trip (STUN Binding / SIP OPTIONS → accepted final response); **0 means no protocol RTT** (nothing answered).
- SIP probes identify as `User-Agent: RelayProbe/0.4 (+https://relayprobe.com/probes)`.
- An IPv6 relay request refused with 440, or with 420 listing `REQUESTED-ADDRESS-FAMILY`, is retried once as IPv4.
- Server-supplied addresses (ALTERNATE-SERVER, the relayed address) may be private only if the target itself is private; link-local and metadata addresses are always refused.
- Server-supplied text is sanitised before it reaches messages; credentials never appear in step messages, summaries or errors.
- CLI default `--timeout` is 10 s (was 5 s); a check finishes within the timeout plus 250 ms, including release.

## [0.3.0] - 2026-12-28

### Changed
- **Renamed to RelayProbe.** Module path is now `github.com/relayprobe/probe` (was `github.com/tempophone/probe`); update imports when upgrading. CLI binary renamed `tempophone-probe` → `relayprobe` (`go install github.com/relayprobe/probe/cmd/relayprobe@latest`).
- SIP probes now identify as `User-Agent: RelayProbe/0.3 (+https://relayprobe.com/probes)` with `From`/`Via`/`Call-ID` on the dedicated probe domain `probe.relayprobe.net`.

### Fixed
- SIP result `CLICommand` printed a non-existent `tempophone check sip …` command; it now prints `relayprobe sip …`.

### Added
- Mock authenticated RFC 5766 TURN server tests verifying `MESSAGE-INTEGRITY` HMAC-SHA1 retry (200 OK relay allocation and 403 auth failure).

## [0.2.0] - 2026-12-27

### Added
- Expanded SSRF guard blocking IPv6 NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo (`2001::/32`), 6to4 (`2002::/16`), IPv4-compatible (`::/96`), and 6to4 relay (`192.88.99.0/24`).
- RFC 5389 IPv6 `XOR-MAPPED-ADDRESS` / `XOR-RELAYED-ADDRESS` decoding and 3-attempt UDP backoff retries.
- RFC 5766 authenticated TURN Allocate retry with `REALM`, `NONCE`, and HMAC-SHA1 `MESSAGE-INTEGRITY`.
- SIP CRLF injection / invalid port validation and 16 KB response header cap.
- `golangci-lint` configuration and CI step.

## [0.1.0] - 2026-12-27

### Added
- Initial extraction of `tempophone-probe` MIT open-source CLI and Go library (`probe/netguard`, `probe/turn`, `probe/sip`).

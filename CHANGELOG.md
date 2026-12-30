# Changelog

All notable changes to `relayprobe` (formerly `tempophone-probe`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-30

Verdicts now say what they verified, and a credentialed TURN check proves media
actually flows through the relay.

### Verdict changes customers will see
- TURN Allocate errors that were warn become **down** (403, 442, 508, 401/441 after credentials, timeouts, malformed replies). 486 (quota reached) stays warn.
- SIP 404/405 and other 4xx (and 3xx, 6xx, 501): warn → **healthy** (`reachability`: the server is alive and speaks SIP). 5xx other than 501 and no final response stay down.
- Credentialed TURN where media does not flow: healthy → **down** (when the probe's network is trusted; otherwise healthy with `coverage: allocation` and an "inconclusive" note). It is always inconclusive when the peer address could only be guessed (the local route IP, e.g. the IPv6→IPv4 fallback), even with `--trust-network`.
- Open relays (an unauthenticated Allocate succeeds): healthy → **warn**; the allocation is released after the check (immediately when no credentials are given).

### Added
- Mock authenticated RFC 5766 TURN server tests verifying `MESSAGE-INTEGRITY` HMAC-SHA1 retry (200 OK relay allocation and 403 auth failure).
- `coverage` on every result: `reachability`, `allocation`, `relay` or `full`.
- Relay round-trip with credentials: the probe is its own peer, sends a token through the relay and back (`Relay Permission`, `Relay Round-trip` steps) and reports `relay_rtt_ms`.
- `Options.TrustPeerNetwork` / CLI `--trust-network`: declare that this host has unrestricted UDP, so a failed round-trip is reported as down rather than inconclusive.
- `addresses` (items `ip`, `status`, `message`): up to 4 resolved addresses are probed (IPv4 first; IPv6 skipped with a note when there is no route). Some failing → warn, all failing → down.
- Every successful Allocate is released (Refresh `LIFETIME=0`) in a `Release Allocation` step.
- SIP: matched final responses only (1xx skipped; Via branch/Call-ID/CSeq checked), Timer A retransmission, SRV lookup, bounded reads, `rport` Via.
- TLS inspection reports expiry and the failure reason (expired, unknown authority, hostname mismatch).
- New status value **`unknown`**: used only when nothing could be tested from this probe (e.g. every address unroutable). Not a failure; exit code stays 0.
- Integration tests against a real coturn (`go test -tags=coturn`) and a `coturn` CI job.

### Changed
- **Renamed to RelayProbe.** Module path is now `github.com/relayprobe/probe` (was `github.com/tempophone/probe`); update imports when upgrading. CLI binary renamed `tempophone-probe` → `relayprobe` (`go install github.com/relayprobe/probe/cmd/relayprobe@latest`).
- SIP probes now identify as `User-Agent: RelayProbe/0.3 (+https://relayprobe.com/probes)` with `From`/`Via`/`Call-ID` on the dedicated probe domain `probe.relayprobe.net`.
- A measured relay loop under 1 ms is reported as `relay_rtt_ms: 1`, never 0.

### Fixed
- SIP result `CLICommand` printed a non-existent `tempophone check sip …` command; it now prints `relayprobe sip …`.

### Changed (JSON and behaviour)
- `coverage` (string); **omitted** when `status` is `unknown`.
- `relay_rtt_ms` (omitted unless a relay round-trip was measured).
- `duration_ms` is the wall time of the whole check (what `total_rtt_ms` used to be).
- `total_rtt_ms` now means the protocol round-trip (STUN Binding / SIP OPTIONS → final response).
- `addresses` (omitted when only one address was probed).
- `relayprobe sip <host>` without a port now does an SRV lookup first.
- Server-supplied addresses (ALTERNATE-SERVER, the relayed address) may be private only if the target itself is private; link-local and metadata addresses are always refused.
- Server-supplied text is sanitised before it reaches messages.
- CLI default `--timeout` is 10 s (was 5 s); a check finishes within the timeout plus 250 ms, including release.
- Credentials never appear in step messages, summaries or errors.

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

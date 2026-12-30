# Probe v0.4.0 — honest verdicts and a real relay test

Status: draft for approval · 2026-12-29 · Project 2 of the RelayProbe refactor

## Intent

A RelayProbe verdict must mean what a customer thinks it means. Today the probe
calls a credential-less TURN server "healthy" on a 401, never releases the
allocations it makes, grades most protocol errors "warn", trusts any SIP line
that comes back, probes one address, and reports wall-clock time as RTT. And even
with credentials it never proves the thing customers care about: that the relay
actually forwards media.

v0.4.0 makes every verdict honest about **what it verified** and adds a **real
media relay round-trip** when credentials are given.

## Goals

1. Every result says how much it proved (`coverage`), and its status is graded
   from protocol facts per RFC 8489 / 8656 (STUN/TURN) and RFC 3261 (SIP).
2. With TURN credentials, verify media actually flows through the relay in both
   directions, and report the relay round-trip time.
3. Leave nothing behind on customer servers: every allocation is released.
4. Bounded resource use against hostile or broken servers (reads, retries, time).
5. Cloud picks up v0.4.0: stores and exposes coverage and relay RTT.

## Non-goals

- A reflector/echo service run by us (decided: the probe is its own peer;
  a configurable external peer can be added later without changing this design).
- TURN over DTLS, TCP relay allocations (RFC 6062), ICE, SIP REGISTER/INVITE
  call tests, NAPTR. RTP/media quality metrics (jitter, loss) beyond one loop.
- Cloud dashboard redesign — project 4. This project only adds a minimal label.

## Anti-goals

- **A green result for something not verified.** Coverage must never overstate.
- **New false alarms from our own network.** If the relay test cannot be run
  meaningfully from where the probe sits (strict NAT), the result says
  "inconclusive", it does not go red.
- **Harming customer servers:** stranded allocations, retry storms, or reading
  unbounded responses.

## Decisions taken with the founder

- **D1 Credential-less grading = A.** A server that answers and challenges for
  auth is `healthy` with `coverage: reachability`. Same for SIP 401/403/407.
  The app shows "relay not verified — add credentials".
- **D2 Relay round-trip ships in v0.4.0.**
- **D3 The probe is its own peer** (no reflector service).

## Result model (breaking, 0.x)

`probe.CheckResult` gains:

| Field | JSON | Meaning |
|---|---|---|
| `Coverage` | `coverage` | `reachability` \| `allocation` \| `relay` \| `full` (see below) |
| `RelayRTTMs` | `relay_rtt_ms,omitempty` (`*int64`) | client → relay → peer → relay → client loop time |
| `DurationMs` | `duration_ms` | whole-check wall time (what `total_rtt_ms` used to be) |
| `Addresses` | `addresses,omitempty` | per-address outcome when more than one address was probed: `{ip, status, message}` |

`TotalRTTMs` (`total_rtt_ms`) keeps its name but now means the **protocol round
trip**: STUN Binding RTT (stun/turn) or OPTIONS → final response RTT (sip).

Coverage per kind:

- `stun`: Binding succeeded → `full`.
- `turn`: answered but no credentials / challenged only → `reachability`;
  credentials accepted and relay allocated but relay test inconclusive →
  `allocation`; media looped through the relay → `relay`.
- `sip`: 2xx → `full`; any other "server alive" final response → `reachability`.
- Down results carry the coverage reached before the failure (informational).

`StepResult` is unchanged; new steps: `Relay Permission`, `Relay Round-trip`,
`Release Allocation`.

## TURN / STUN behaviour

Transactions:
- Responses whose transaction ID doesn't match are **discarded and reading
  continues** until the deadline (UDP and stream). Not an error. (#8)
- UDP retransmission per RFC 8489: RTO 500 ms doubling, within the deadline.

Allocate grading (#6, #9):

| Situation | Status | Coverage | Note |
|---|---|---|---|
| No creds, 401 challenge | healthy | reachability | "auth active; relay not verified" |
| No creds, Allocate **succeeds** | warn | allocation | "relay accepts unauthenticated allocations" (open relay); released immediately |
| Creds, 401 → authenticated Allocate succeeds | (relay test decides) | allocation/relay | |
| 438 Stale Nonce | retry once with new NONCE | | |
| 300 Try Alternate | follow ALTERNATE-SERVER once on a new connection (netguard applies — blocked → down; TLS still verifies the **original** hostname). The rest of the flow (auth, relay test, release) runs on the alternate; verdict and coverage come from there, with a note "redirected to X" *(my call)* | | |
| Credentials given, but the unauthenticated Allocate **succeeds** | warn | (relay test decides: `relay` or `allocation`) | open relay; the relay test runs on that allocation, then it is released *(my call)* |
| 401 after credentials / 441 Wrong Credentials | down | reachability | "credentials rejected" |
| 403 Forbidden, 442 Unsupported Transport, 508 Insufficient Capacity | down | reachability | |
| 486 Allocation Quota Reached | warn | reachability | "quota reached for this user" |
| Allocate timeout (Binding worked) | down | reachability | "TURN service not answering" |
| Other error codes / malformed | down | reachability | code + reason in message |

Release (#7): after **any** successful Allocate, send Refresh with LIFETIME=0
(authenticated when credentials were used; one retry on 438). Best effort: the
outcome is a `Release Allocation` step that never changes the verdict, except a
log-worthy note when it fails.

## Relay round-trip (new)

Runs only after an authenticated Allocate succeeded (relayed address R).
Socket A = the TURN client connection (any transport). Socket B = a new UDP
socket (same IP family as R), playing the remote peer.

1. **Learn B's public address.** B sends a STUN Binding to the target host on
   UDP (same port; if the target is TCP/TLS-only, the standard port 3478 is
   tried). On no answer, B's address is assumed to be (A's mapped IP, B's local
   port).
2. **Permission.** A sends CreatePermission for B's public IP (authenticated,
   438 retry once). Error → `Relay Permission` step: 403 → warn "server policy
   forbids peer address"; others → down.
3. **Open the path.** B sends one datagram to R (opens B's NAT for R; arrives at
   A as a Data indication — accepted and ignored).
4. **Loop.** A sends a Send indication to B carrying a random 16-byte token;
   B echoes it to R; A receives it as a Data indication. Up to 3 attempts within
   the remaining time. Loop time → `RelayRTTMs`.
5. Release (as above), close B.

Verdict:
- Token looped → healthy, coverage `relay`.
- No token back, and the probe's network is **trusted**: down,
  "relay allocated but media does not flow".
- No token back, network **not trusted**: healthy, coverage `allocation`,
  note "relay test inconclusive from this network".

*(Builder-check calls, marked "my call" = settled by Claude, not the founder.)*

**Trusted network (my call).** A failure only goes red when our own side is
ruled out:
- `Options.TrustPeerNetwork` (new) declares the probe host has unrestricted
  outbound/inbound UDP (public IP or 1:1 NAT, no egress port filtering). Cloud
  agents set it from `AGENT_PUBLIC_UDP` (default `true` in prod compose, `false`
  in dev); this is a documented requirement for agent hosts. Our canaries
  remain the guard against our own breakage.
- Without the flag (CLI default) the network counts as trusted only when **both**
  hold: (a) B's public address was learned in step 1 with IP = A's mapped IP and
  port = B's local port (no NAT / port-preserving), and (b) B's step-3 datagram
  arrived at A as a Data indication (proves B can reach the relay port range).
  Then a failed loop means the relay → peer direction is broken: down. Otherwise
  inconclusive. The step-3 datagram is therefore recorded, not ignored.
- TCP/TLS-only targets where B's Binding gets no answer: B's address is assumed
  (A's mapped IP, B's local port); condition (a) fails, so only the flag can
  make a failure red.

**Relayed address safety (my call).** netguard applies to R (XOR-RELAYED-ADDRESS)
before any datagram is sent to it. A private/reserved R (classic coturn behind
NAT without `external-ip`) → down, "relay advertises private address X — check
the server's external IP setting"; no packets are sent. `AllowPrivate` (tests,
CLI on a LAN) skips this. The coturn CI job uses `AllowPrivate`.

**Relay family (my call).** The relay test uses the family of the address it
runs on: IPv4 by default; for an IPv6 address it requests an IPv6 relay
(REQUESTED-ADDRESS-FAMILY, RFC 8656) and B is an IPv6 socket. Mapped-address
comparisons are always within the same family.

## SIP behaviour (#11, plus read bound)

- **Final response only:** 1xx are skipped; keep reading until a final response
  or the deadline.
- **Match:** only responses whose Via branch, Call-ID and CSeq match ours count;
  others are discarded.
- **Via:** uses the real local address of the socket (`rport`), not a fixed host.
- **UDP retransmission (Timer A):** T1 = 500 ms doubling, within the deadline.
- **TLS name with SRV (my call):** the certificate passes if it matches either
  the original SIP domain (RFC 5922) or the SRV target host (common in real
  deployments); the step message says which matched. Avoids false downs on
  working providers.
- **SRV:** when the target is a hostname without an explicit port, look up
  `_sips._tcp` (tls) / `_sip._tcp` / `_sip._udp`; use the lowest-priority,
  highest-weight record; netguard applies to the resolved target. No SRV →
  default port.
- **Bounded reads:** the first line and the whole header block are limited to
  16 KiB total on stream transports (UDP: 64 KiB datagram buffer); over-long →
  down "malformed response".
- **Grading:**
  - 2xx → healthy, `full`.
  - 401, 403, 407 → healthy, `reachability` ("auth/ACL active").
  - Other 3xx, 4xx, 6xx, and 501 → healthy, `reachability`, code shown
    (server alive and parsing SIP).
  - 5xx except 501 → down.
  - No final response by deadline → down.

## TLS (#10)

The handshake verifies the chain manually (custom `VerifyConnection`) so that
on a verification failure we still report the leaf certificate's expiry and
the reason (expired, unknown authority, hostname mismatch). Verdict stays down
on any verification failure; `TLSDays` is set whenever a certificate was seen.
Expiry < 14 days stays warn.

## Addresses (#12)

- Resolve all A and AAAA records (netguard still rejects if *any* is blocked).
- Probe up to 4 addresses (IPv4 first, then IPv6), concurrently, sharing the
  timeout. IPv6 addresses are skipped with a note when the probe host has no
  IPv6 route (detected by a UDP "connect" to the address failing with
  network-unreachable).
- Overall: all probed addresses fail → down; some fail → warn
  ("1 of 3 addresses failing: …"); all pass → the per-address grading.
- Top-level fields (`ResolvedIP`, steps, RTTs) describe the first address that
  was probed successfully, or the first failing one when all fail. `Addresses`
  lists every address probed when more than one.
- **Multi-address + relay (my call).** Phase 1, concurrent on all probed
  addresses: Binding and an *unauthenticated* Allocate (401 challenge expected;
  an unexpected success is released immediately and graded open-relay warn).
  Phase 2, sequential, only on the **primary** address — the first address in
  IPv4-then-IPv6 order that passed phase 1: authenticated Allocate, relay
  round-trip, release. So at most one authenticated allocation per check (no
  self-inflicted 486). Top-level coverage is the primary's coverage; other
  addresses report at most `reachability` in `Addresses`.

## Timing (#24)

`total_rtt_ms` = protocol RTT (above), `duration_ms` = wall time,
`relay_rtt_ms` = relay loop. CLI default timeout rises from 5 s to 10 s (relay
test needs ~6 round trips).

## CLI

- Human output shows coverage ("relay verified", "reachability only — add
  --username/--credential to test the relay") and relay RTT.
- Exit code unchanged: non-zero only on down.
- `--json` emits the new fields.

## Cloud adoption (separate PR in relayprobe/cloud)

- Bump `github.com/relayprobe/probe` to v0.4.0; agent job timeout default stays
  10 s (cap 60 s).
- `probe_runs` gains `coverage TEXT` and `relay_rtt_ms INT` (nullable, migration
  012); results ingestion stores them (sanitized like other strings, enum-checked).
- API: runs and monitors expose `coverage` and `relay_rtt_ms`; latest coverage
  on the monitor list.
- SPA: a small coverage label on the monitor row/detail ("relay verified" /
  "reachability only — add credentials"). Full UX in project 4.
- SSE `probe_run` carries both fields.
- **RTT consistency (my call):** migration 012 also adds `protocol_rtt_ms`
  (the probe's new `total_rtt_ms`). The API's `total_rtt_ms` / `last_rtt_ms`,
  status-page sparklines, SSE and hourly rollups all switch to it, so latency
  graphs show network RTT and don't jump when the relay test is added;
  `duration_ms` stays as the wall-time column. Old rows (NULL) fall back to
  `duration_ms`.
- The evaluator is unchanged: it consumes `status` only.

## Verdict changes customers will see (release notes)

- TURN Allocate errors that were warn become down (403/508/timeouts…).
- SIP 404/405/other 4xx: warn → healthy (reachability).
- Credentialed TURN where media doesn't flow: healthy → down.
- Open relays (unauthenticated Allocate succeeds): healthy → warn.

## Testing

- Unit tests with in-process fake STUN/TURN and SIP servers for every grading
  row above, txID mismatch, 438/300 handling, release, bounded reads, Timer A,
  1xx skipping, response matching.
- **Integration:** CI job with a real **coturn** container (static user) —
  relay round-trip end-to-end over udp/tcp, release verified via coturn's
  allocation count, inconclusive path simulated by a peer socket that drops.
- TLS tests with generated certificates (expired, wrong host, unknown CA).
- Dual-stack tests with a fake resolver.

## Delivery

One PR in relayprobe/probe → tag v0.4.0; then one PR in relayprobe/cloud
adopting it. CHANGELOG/README document the verdict changes.

## Left to the builder

Internal structure (e.g. a transaction helper shared by Binding/Allocate/
Refresh/CreatePermission), exact message wording, test layout, coturn config
details.

## Amendments after final review (2026-12-30)

- **Relay proof:** B answers each request token with its own random reply token, and A accepts a Data indication only if its XOR-PEER-ADDRESS IP is B's — so a server that reflects Send → Data without relaying cannot earn `relay`.
- **Fair window before a trusted-network down:** a lost token counts against the relay only after a loop of ≥ max(300 ms, 2× Allocate RTT), and an unanswered CreatePermission only after ≥ max(1 s, 2× Allocate RTT) — less time proves nothing about the server.
- **Budget or cancellation → inconclusive:** a CreatePermission or loop that was cut short by the budget (or never sent) or by a cancelled context is inconclusive, never down — no red the probe itself caused.
- **Second redirect → warn:** an alternate that redirects again is warn, not down, because the one-redirect limit is ours, not a server failure.

Known limit: a cancel or budget exhaustion *before* the relay test (DNS, connect, Binding, Allocate) can still grade down. Consumers should discard the results of cancelled checks.

# relayprobe

Fast, zero-bloat synthetic probe CLI and Go library for **STUN/TURN** and **SIP** endpoints.

- **MIT licensed** · single static binary · pure Go stdlib networking
- Post-DNS **SSRF guard** (`probe/netguard`) prevents private/loopback/metadata IP dialing
- Built for CI/CD, local debugging, and multi-region synthetic monitoring

## Install

```bash
go install github.com/relayprobe/probe/cmd/relayprobe@latest
```

## Usage

```bash
# STUN / TURN check
relayprobe turn stun:stun.l.google.com:19302
relayprobe turn turns:turn.example.com:5349 --json

# TURN with credentials: also verifies media through the relay
relayprobe turn "turn:turn.example.com:3478" --username u --credential p

# SIP OPTIONS + TLS check
relayprobe sip sip.example.com:5061 --transport tls
```

Only on a host with a public IP and no NAT (or 1:1 NAT, no UDP filtering), add
`--trust-network` so a relay that does not carry media is reported `down`
instead of inconclusive (see [Relay test](#relay-test)):

```bash
relayprobe turn "turn:turn.example.com:3478" --username u --credential p --trust-network
```

## What a verdict means: coverage

Every result carries a `coverage` field saying how much was actually proved. A green result never claims more than that.

| Coverage | Meaning |
|---|---|
| `reachability` | The endpoint answered (STUN Binding; TURN challenged for auth; SIP replied with a non-2xx final response). Nothing deeper was tested. |
| `allocation` | A relay was allocated (credentials accepted, or an open relay accepted an unauthenticated Allocate), but the relay path itself was not verified. |
| `relay` | A token was sent through the relay and came back: media verified both ways. |
| `full` | Everything the check can test was tested (STUN Binding ok; SIP 2xx). |

`coverage` is absent only when `status` is `unknown` (nothing could be tested from this probe, e.g. every address was unroutable). On a `down` result, `coverage` is the level reached before the failure (informational).
`total_rtt_ms` is the protocol round-trip (STUN Binding, or SIP OPTIONS → accepted final response); `0` means no protocol RTT (nothing answered). `duration_ms` is the whole check, `relay_rtt_ms` the relay loop.

Without TURN credentials a server that challenges for auth is `healthy` with `coverage: reachability` — the CLI tells you to add `--username/--credential`.

## Relay test

With `--username` and `--credential`, after a successful Allocate the probe **is its own peer**: it opens a second UDP socket, grants it a permission on the relay (CreatePermission), then sends a random token through the relay to that socket, which answers with its own random reply token; only that reply, arriving from the peer's address, proves the loop (a server that merely reflects what it is sent earns no `relay`). No third-party service is involved. The allocation is always released afterwards (Refresh `LIFETIME=0`).

If the token does not come back, the result depends on whether our side can be ruled out:

- **Trusted network** (`--trust-network`, or `TrustPeerNetwork` in the library): the host has unrestricted UDP, so the relay is at fault → `down`. The exception: when the peer address could only be guessed (the local route IP, e.g. the IPv6→IPv4 fallback), the result is always inconclusive, even with `--trust-network`.
- **Otherwise** the probe only goes red when it can show it has no NAT/filtering in the way; if not, the result is `healthy` with `coverage: allocation` and an "inconclusive from this network" note.
- **Never red from the probe's own limits:** if too little of the timeout is left for a fair test (a CreatePermission given under ~1 s, or a loop under max(300 ms, 2× the Allocate round-trip)), or the caller cancels the check, the relay test is inconclusive.

Timing: the library's default `Timeout` is 5 s, the CLI's 10 s. A credentialed check needs about six round-trips (Binding, the challenged and the authenticated Allocate, CreatePermission, the loop, the release) and keeps 500 ms in reserve for the release, so callers that test the relay should set `Timeout` to at least 10 s.

NAT caveat: behind a NAT or egress firewall the peer socket may be unreachable from the relay, so the test cannot tell a broken relay from a restrictive network. Run it from a host with a public IP (or 1:1 NAT) and pass `--trust-network`.
A relay that advertises a private address (e.g. coturn without `external-ip`) is `down`, unless the target itself is private and private targets are allowed (the CLI default; `AllowPrivate` in the library).

Limitations:

- Credentials are not SASLprep'd; non-ASCII usernames/passwords may fail on strict servers.
- If the response to the authenticated Allocate is lost over UDP, the probe sends one blind release (Refresh `LIFETIME=0`, not awaited); if that is lost too, the allocation lives until its server-side lifetime. Over TCP/TLS it ends with the connection.
- On a TURN `300 Try Alternate` redirect the probe follows it once and sends its credentials (as an HMAC, not in clear) to the alternate server; a second redirect is reported as `warn` and not followed.

### Server-supplied addresses (library)

A TURN server chooses some of the addresses the probe contacts: the `ALTERNATE-SERVER` of a redirect, the relayed address of the relay test, and (after a redirect) the alternate's IP that the peer socket's Binding goes to. By default any public address and port is accepted, so a hostile server can point the probe at a host and port of its choosing (over TCP, the result shows whether that port accepted a connection). Services that run checks for untrusted users should restrict this:

- `AlternatePorts []uint16` — the only ports a redirect may name (e.g. `3478, 5349, 443`). Not applied to the relayed address, whose port is ephemeral.
- `ServerSuppliedGuard func(ctx context.Context, addr netip.AddrPort) error` — called with the check's context for every server-supplied address before anything is sent to it (e.g. to apply your own blocklist). A non-nil error refuses it. For the IPv6 transition forms netguard decodes (6to4, NAT64 `64:ff9b::/96`, IPv4-compatible) it is asked about the embedded IPv4 as well; SIIT `::ffff:0:0/96` and NAT64 network-specific prefixes are not decoded.

A refused address is never contacted. Because the refusal is the probe's choice, not the server's failure, it never turns a check red: the redirect is not followed (or the relay test is skipped) and the step is `INCONCLUSIVE`, naming only the address or port — the guard's error text is not shown. Both run in addition to the built-in private/reserved-range check, never instead of it (that check's refusals stay `BLOCKED`, `down`). The CLI sets neither.

Note: the policy message is distinct from a normal connection outcome, so the operator of a TURN server can learn which of the addresses it named your policy refused.

## Verdict changes in v0.4.0

- TURN Allocate errors that were warn are now down (403/508/timeouts…); 486 stays warn.
- SIP 404/405/other 4xx: warn → healthy (`reachability`).
- Credentialed TURN where media does not flow: healthy → down.
- Open relays (unauthenticated Allocate succeeds): healthy → warn.
- New `unknown` status when nothing could be tested; `relayprobe sip <host>` without a port now does an SRV lookup first; CLI default timeout is 10 s.

See [CHANGELOG.md](CHANGELOG.md) for the full list.

## Hosted Multi-Region Cloud

Need 1-minute checks from multiple regions, Slack/Discord/PagerDuty alerts, live SSE dashboard, and 90-day latency history?  
Check out **[relayprobe.com](https://relayprobe.com)**.

## Development

```bash
go test -race ./...
go build -o bin/relayprobe ./cmd/relayprobe

# real-coturn integration tests (~10 s): start coturn, then point COTURN_ADDR at it
# (default 127.0.0.1:3478). testdata/turnserver.conf is for CI/throwaway hosts only.
docker run -d --name relayprobe-coturn-test --network host \
  -v "$PWD/testdata/turnserver.conf:/etc/coturn/turnserver.conf:ro" \
  coturn/coturn:4.7.0 -c /etc/coturn/turnserver.conf
COTURN_ADDR=127.0.0.1:3478 go test -tags=coturn ./probe/turn/ -run Coturn
docker rm -f relayprobe-coturn-test
```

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
relayprobe turn "turn:turn.example.com:3478" --username u --credential p --trust-network

# SIP OPTIONS + TLS check
relayprobe sip sip.example.com:5061 --transport tls
```

## What a verdict means: coverage

Every result carries a `coverage` field saying how much was actually proved. A green result never claims more than that.

| Coverage | Meaning |
|---|---|
| `reachability` | The endpoint answered (STUN Binding; TURN challenged for auth; SIP replied with a non-2xx final response). Nothing deeper was tested. |
| `allocation` | A relay was allocated (credentials accepted, or an open relay accepted an unauthenticated Allocate), but the relay path itself was not verified. |
| `relay` | A token was sent through the relay and came back: media verified both ways. |
| `full` | Everything the check can test was tested (STUN Binding ok; SIP 2xx). |

`coverage` is absent only when `status` is `unknown` (nothing could be tested from this probe, e.g. every address was unroutable).
`total_rtt_ms` is the protocol round-trip, `duration_ms` the whole check, `relay_rtt_ms` the relay loop.

Without TURN credentials a server that challenges for auth is `healthy` with `coverage: reachability` — the CLI tells you to add `--username/--credential`.

## Relay test

With `--username` and `--credential`, after a successful Allocate the probe **is its own peer**: it opens a second UDP socket, grants it a permission on the relay (CreatePermission), then sends a random token through the relay to that socket and reads it echoed back. No third-party service is involved. The allocation is always released afterwards (Refresh `LIFETIME=0`).

If the token does not come back, the result depends on whether our side can be ruled out:

- **Trusted network** (`--trust-network`, or `TrustPeerNetwork` in the library): the host has unrestricted UDP, so the relay is at fault → `down`. The exception: when the peer address could only be guessed (the local route IP, e.g. the IPv6→IPv4 fallback), the result is always inconclusive, even with `--trust-network`.
- **Otherwise** the probe only goes red when it can show it has no NAT/filtering in the way; if not, the result is `healthy` with `coverage: allocation` and an "inconclusive from this network" note.

NAT caveat: behind a NAT or egress firewall the peer socket may be unreachable from the relay, so the test cannot tell a broken relay from a restrictive network. Run it from a host with a public IP (or 1:1 NAT) and pass `--trust-network`.
A relay that advertises a private address (e.g. coturn without `external-ip`) is `down`, unless the target itself is private and private targets are allowed (the CLI default; `AllowPrivate` in the library).

Limitations:

- Credentials are not SASLprep'd; non-ASCII usernames/passwords may fail on strict servers.
- If the response to the authenticated Allocate is lost, that allocation cannot be released and lives until its server-side lifetime.
- On a TURN `300 Try Alternate` redirect the probe follows it once and sends its credentials (as an HMAC, not in clear) to the alternate server.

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

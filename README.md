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

# SIP OPTIONS + TLS check
relayprobe sip sip.example.com:5061 --transport tls
```

## Hosted Multi-Region Cloud

Need 1-minute checks from multiple regions, Slack/Discord/PagerDuty alerts, live SSE dashboard, and 90-day latency history?  
Check out **[relayprobe.com](https://relayprobe.com)**.

## Development

```bash
go test -race ./...
go build -o bin/relayprobe ./cmd/relayprobe
```

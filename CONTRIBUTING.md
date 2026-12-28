# Contributing to tempophone-probe

Thanks for helping improve `tempophone-probe`!

## Development Setup

Requirements:
- Go 1.27+
- [just](https://github.com/casey/just) (optional, convenient task runner)
- [golangci-lint](https://golangci-lint.run/)

## Common Commands

```bash
just test   # go test -race ./...
just lint   # golangci-lint run ./...
just build  # build static binary to bin/tempophone-probe
```

## Guidelines

- Keep the library zero-bloat (minimal external dependencies; stdlib preferred for networking/protocol code).
- Always preserve post-DNS SSRF protection in `probe/netguard` — never dial raw user-supplied hosts without resolving and validating the IP first.
- Add unit tests for protocol parsing and boundary cases; prefer deterministic local mock UDP/TCP servers over live internet calls in tests.
- Ensure `just test` (with `-race`) and `just lint` pass before opening a pull request.

## Pull Requests

1. Create a focused branch from `main`.
2. Make minimal, clear changes with tests.
3. Run `just test && just lint`.
4. Open a PR summarizing *why* the change is needed and how it was verified.

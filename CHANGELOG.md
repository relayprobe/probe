# Changelog

All notable changes to `tempophone-probe` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

# Security Policy

## Reporting a Vulnerability

Because `tempophone-probe` performs outbound network probing and enforces SSRF protections (`probe/netguard`), we take security reports seriously — especially SSRF bypasses, DNS rebinding issues, packet parsing panics/DoS, and credential handling bugs.

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, please report them via GitHub's private vulnerability reporting (**Security → Advisories → Report a vulnerability**) on this repository, or email `security@tempophone.com` with:

- A description of the issue and affected version/commit
- Steps or a minimal proof of concept to reproduce
- Any suggested fix (optional)

We will acknowledge receipt within 48 hours and coordinate a fix and disclosure timeline with you.

## Supported Versions

Only the latest release on `main` receives security fixes.

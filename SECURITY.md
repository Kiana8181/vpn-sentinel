# Security

VPN Sentinel runs as your normal user, binds only to `127.0.0.1`, and protects its local API with a random per-launch token plus Host and Origin checks.

## Reporting a vulnerability

Please report security problems **privately** using GitHub's "Report a vulnerability" button (Security tab → Advisories) rather than a public issue. Include steps to reproduce and your macOS version. This is a hobby project, so there is no guaranteed response time, but reports are taken seriously.

Examples of what is in scope: a way for a website or another local user to control the app's local API, closing processes that should be protected, or writing outside the settings folder.

## What this tool is not

It is not a firewall or a kill switch. It quits apps after it notices the VPN is down. Use your VPN's own kill switch alongside it.

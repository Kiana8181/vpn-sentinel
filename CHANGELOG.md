# Changelog

## 1.0.0
- First release: a Mac app with a window to choose apps that are closed when the VPN drops.
- VPN detection by network route (any tunnel interface), optional Windscribe CLI status, optional public-IP check.
- Debounce, wake-from-sleep grace, wait-for-VPN-first, keep-closing, preview and "close now" test.
- Runs as the normal user, no sudo, no login item or daemon. Optional `~/Applications` app via `install.sh`.
- Verified on macOS 27 / Apple Silicon with Windscribe, including closing real processes (dummy apps).

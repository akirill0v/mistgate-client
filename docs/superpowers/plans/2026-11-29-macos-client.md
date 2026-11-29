# Mistgate macOS Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a local macOS/arm64 Mistgate client with the existing four VPN protocols.

**Architecture:** Tauri reuses the existing JSON-RPC with a Darwin Unix transport. The root Go daemon runs under launchd and owns utun, routing, DNS and pf.

**Tech Stack:** Go, Tauri 2/Rust, React, launchd, SystemConfiguration, Keychain, pf.

**Spec:** [macOS port research](../../../../../../docs/macos-port-research.md), supplied in the primary checkout, with the approved overrides below.

## Global Constraints

- Per-app is an explicit unsupported capability on macOS; never silently apply per-app rules as global rules. Preserve route/IP rules.
- No Apple signing configuration, notarization, signature-based peer checks, macOS auto-update or SMAppService. No unsigned update channel.
- Keep Windows behavior and CI intact. Start with local arm64; do not claim other architectures or OS versions without testing.
- No privileged execution on the developer host without consent; use a disposable macOS environment for network/firewall acceptance.

## Review Focus

- Reject unauthorized or unverifiable peers before any RPC; reject a non-root daemon before sending requests (tasks 3–4).
- Avoid packet corruption from Darwin's four-byte utun address family header (task 6).
- Restore only owned routes and DNS after partial setup or network change (task 7).
- Do not overwrite subscription data on temporary Keychain failure (task 5).
- Verify the pf anchor is active and does not flush or replace other rules (task 8).

## Tasks

### 1. Restore Go Darwin build
- [x] Reproduce with `cd core && GOOS=darwin GOARCH=arm64 go build ./...`.
- [x] Review the supplied patch and apply its minimal portability changes. Prefer sharing the existing pure address filter over duplicating it. Keep unsupported platform paths explicit.
- [x] Verify native `go test ./...` plus Darwin/arm64 and Windows/amd64 builds; commit the slice.

### 2. Build Tauri without Windows assets (independent of task 1 until native bundle test)
- [x] Reproduce the missing .exe/.dll on macOS. Split Windows resources and NSIS settings out of the base Tauri config; audit `ui/tools/prepare-bundle.mjs` for platform dispatch. Bundle the native daemon; disable macOS updater.
- [x] Verify pnpm build, frozen dependency resolution and cargo check --locked, then bundle .app without DMG/signing/notarization requirements. Verify Windows resource preparation is unchanged.

### 3. Local daemon and IPC (after 1)
- [x] Add Darwin install, uninstall and allow-UID commands alongside the Go service implementation. Use a root-owned daemon path, system launchd plist, explicit root-owned data directory and `/Library/Application Support/MistgateIPC/mistgate.sock`. Do not accept a user-writable executable or allow-list in the privileged path.
- [x] Add Darwin Unix listener in Go IPC, check kernel peer UID against the root-managed allow-list before ServeConn. Test authorized RPC, unexpected UID, unavailable credentials, missing allow-list and unsafe socket path. Preserve Windows IPC byte-for-byte where possible.

### 4. Desktop IPC and shell (after 2; integrate after 3)
- [x] Add Rust UnixStream transport to `ui/src-tauri/src/bridge.rs`, verify UID 0 before sending data, reuse current framing and reconnection. With fake daemon test request, events, restart and rejection of wrong peer.
- [ ] Verify tray, windows, deep link, notifications and autostart against WKWebView/Tauri. Hide or disable per-app controls on macOS; do not advertise unavailable functionality.

### 5. Subscription storage (after 1, independent of 3 and 6)
- [ ] Add Darwin System Keychain protection via the existing subs protection seam; no plaintext fallback. Injected-key tests pass for reopen/decryption and preserve existing bytes on Keychain error. Verify live launchd access after restart and after replacing the unsigned daemon with a different build; the default Keychain ACL may reject the replacement.

### 6. utun packet transport (after 1)
- [ ] Use the pinned tun dependency for utun. Adapt packet I/O for the Darwin four-byte prefix at the device boundary. IPv4/IPv6 round trips and malformed packet tests passed and the adapter review approved commit `7014a40`. Validate native interface creation and MTU only in an authorized environment.

### 7. Tunnel lifecycle and routing (after 6)
- [x] Wire existing Hysteria2, AmneziaWG, VLESS and TrustTunnel engines and their common netstack through Darwin. Keep outbound connections physically scoped, install owned routes and supplemental DNS, and roll back on errors, disconnect or network changes.
- [ ] Exercise routing/DNS success and failure with unit tests and a disposable macOS smoke; verify no silent IPv6 or DNS bypass. Keep Windows route code intact.

### 8. Kill switch and local proxy firewall (after 7)

**Blocked for system VPN:** the experimental adapter is not connected. Apple PF binds rules by interface name; after a crash a newly created `utun` can inherit the old allowance. The app must refuse protected mode until enforcement is tied to the owned interface lifetime.

- [ ] Apply and verify an owned pf anchor without modifying unrelated rules; fail closed when enabled but activation fails. Verify ordinary/loopback proxy behavior, disconnect, simulated loss of tunnel, IPv6/DNS leak prevention and clean rollback.

### 9. Integration and acceptance (after 2–8)
- [x] Add macOS arm64 CI checks alongside current Windows jobs. Run Go tests, TypeScript check/build, Rust locked checks and package verification. Document local CLI installation and removal and residual signing/distribution limits.
- [ ] Exercise four real protocols and restart/rollback paths with authorized endpoints; report checks not runnable locally. Review whole diff before handing off; no merge or push.

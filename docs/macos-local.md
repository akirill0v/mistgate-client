# Local macOS build (Apple silicon)

> Подробная пошаговая инструкция по сборке, установке, проверке и удалению на русском: [macos-install.ru.md](macos-install.ru.md).

Use a disposable macOS arm64 machine or VM. This is an unsigned local .app,
not a release: no Apple distribution signing, notarization, installer, signature-based
IPC identity checks, or macOS updater. Per-app rules are unsupported; they are
not applied as global rules. The macOS app does not provide a kill switch:
its experimental PF adapter is not wired into the VPN. Do not rely on traffic
being blocked when the tunnel fails or disconnects.

## Build

From the repository root, with Xcode Command Line Tools, Go 1.27.4, Rust, Node
and pnpm installed, and no signing or bundle configuration overrides:

```sh
cd ui
pnpm install --frozen-lockfile
export CC="$(xcrun --find clang)"
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export LIBRARY_PATH="$SDKROOT/usr/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
pnpm bundle
```

The [build script](../ui/tools/prepare-bundle.mjs) builds the arm64 daemon with
cgo for System Keychain and DNS. The commands below assume you are still in
`ui` and using Cargo's default target directory.

## Install and remove

On a clean test machine, inspect the locally built payload before staging it as
root. Do not stage a download you have not verified or overwrite an existing helper.
Run from the intended GUI user's shell so `id -u` runs **before** elevation:

```sh
app=src-tauri/target/release/bundle/macos/Mistgate.app
daemon=/Library/PrivilegedHelperTools/com.mistgate.clientd
sudo /usr/bin/install -d -o root -g wheel -m 0755 /Library/PrivilegedHelperTools
sudo /usr/bin/install -o root -g wheel -m 0755 "$app/Contents/Resources/mistgate-clientd" "$daemon"
sudo "$daemon" install
sudo "$daemon" allow-uid "$(id -u)"
open "$app"
```

[Install](../core/cmd/mistgate-clientd/service_darwin.go#L99) takes no flags.
It checks the staged root-owned helper and parent paths, creates the private
`/Library/Application Support/Mistgate` data directory and the
`/Library/Application Support/MistgateIPC` socket directory if absent, then
validates and bootstraps `/Library/LaunchDaemons/com.mistgate.clientd.plist`.
The GUI runs unprivileged and connects to `mistgate.sock` in the IPC directory.
`allow-uid` adds the numeric UID to the root-managed `allowed-uids.json` in the
private data directory; no GUI account is enrolled automatically.

Disconnect and quit the GUI, then run `sudo "$daemon" uninstall`. It verifies the
exact plist, boots out `system/com.mistgate.clientd` and removes only the plist.
The helper, app, data (including allowed UIDs), IPC directory, and Keychain item
are not removed by this command.

**Recovery:** Failed bootstrap retains the verified plist. Inspect launchd state
(e.g. `sudo /bin/launchctl print system/com.mistgate.clientd`), resolve the
failure, and retry `install`; an existing plist is accepted only if it passes
path checks and matches the built-in contents. Failed bootout also retains the
plist. Only after independently confirming the system job is absent, use
`sudo "$daemon" uninstall --already-unloaded`: it still verifies the plist,
skips bootout and removes the plist. A missing or changed plist is an error,
not a successful no-op; do not use the flag to bypass a still-loaded job.

**Keychain:** The daemon uses the System Keychain without UI or plaintext
fallback. A different local build can lose access to the existing key under the
item's default ACL, making saved subscriptions unreadable. Preserve the old
helper and encrypted data before a replacement test; do not delete the key to
work around an access failure.

**GUI autostart:** Changes take effect at the next login. If Mistgate cannot
verify that an existing LaunchAgent belongs to it, it leaves the file unchanged.
Inspect that registration before attempting manual recovery.

## Disposable smoke checklist (not a readiness claim)

- [ ] Install and confirm launchd starts the root helper. Check authorized GUI
  RPC and rejection from an unlisted UID. Verify reconnect after daemon restart,
  subscription reload through the Keychain, and uninstall/retained paths.
- [ ] Capture the baseline with `ifconfig`, `netstat -rn` and `scutil --dns`.
  Check utun/MTU, IPv4 and IPv6 split defaults, physical uplink for server
  traffic, and supplemental DNS. Check DNS and IPv6 for bypass, and compare
  routes and DNS after disconnect, failed setup, restart, and uplink change.
- [ ] With authorized endpoints, connect and pass real traffic separately over
  Hysteria2, AmneziaWG, VLESS, and TrustTunnel; check disconnect and recovery.
- [ ] Exercise the macOS shell: main window, tray/quick panel, deep links,
  notifications, autostart, and disabled or absent per-app controls.
- [ ] Once pf support lands, verify the owned anchor is effective without
  disturbing unrelated rules. Test fail-closed activation/tunnel loss, proxy
  and loopback behavior, IPv6/DNS leaks, and rollback. Do not rely on a macOS
  kill switch until these checks pass.

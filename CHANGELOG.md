# Changelog

## 2.0.0

### Added

- **Live DNS Sinkhole & CNAME Uncloaking (`src/dns_proxy.rs`, `src/trie.rs`)**: Optional local RFC 1035 UDP/TCP proxy (`--dns-daemon [--port <u16>]`, default `127.0.0.1:53535`) backed by a reversed-label `DomainTrie` (exact, wildcard, and whitelist overrides; zero `unsafe`), strict 4096-byte packet & 16-jump compression-loop guards, live DGA blocking/flagging, answer-section `CNAME` uncloaking rewrite, volatile 200-entry zero-PII `live_feed.json` (`--live-feed`), and `dns.lock` + `PR_SET_PDEATHSIG` lifecycle safety.
- **Cross-Plugin Threat & Posture Bridge (`$XDG_RUNTIME_DIR/omablock/`)**: Atomically writes mode-`0600` `O_NOFOLLOW` `threat_events.jsonl` (capped at 500 lines / 256 KiB), `posture.json` (updated on every status/apply/pause/toggle even when `--dns-daemon` is off), and `live_feed.json`.
- **Developer Profile & Regional/Phishing Packs (`src/compiler.rs`)**: Added `BlockingLevel::Developer` (`developer`) with exemptions for `sentry.io`, `firebaseio.com`, `npmjs.org`, `crates.io`, `localhost`, and related developer endpoints; built-in curated `turkish` ad/tracker and `phishing` packs (`--set-cat-turkish`, `--set-cat-phishing`); bounded 4-thread concurrent HTTPS blocklist updater with `ETag` / `If-Modified-Since` caching (`feeds_meta.json`), SHA-256 provenance, and a 10,000-rule minimum sanity guard.
- **DoT-Safe nftables & Optional DNS Redirect (`omablock-hosts-sync`)**: Exempts `systemd-resolve` numeric UID on `tcp/udp dport { 53, 853 }` so Omarchy 4.6 `omarchy-dns` DoT works seamlessly; expands `bad_ipv4`/`bad_ipv6` sets to include AdGuard, NextDNS, and CleanBrowsing alongside Cloudflare, Google, and Quad9; adds `--enable-dns-redirect <port>` (port `1024..=65535` + owned daemon heartbeat check) and `--disable-dns-redirect`; extends non-clobber `"_omablock_managed": true` DoH-off policies to `/etc/firefox/policies/policies.json` and `/etc/librewolf/policies/policies.json`.
- **OmaBlock Shield Bridge v2.0 for Chrome AND Firefox (`extensions/`)**: Deterministic generator (`extensions/build-extensions.py` with `--check` mode) emitting both `extensions/chrome/` and `extensions/firefox/` (Gecko MV3 with `data_collection_permissions.required: ["none"]`, real PNG icons, no Chrome `key`), 3,000 ad/tracker DNR rules (`rules/ads_trackers.json`), 20-parameter URL tracking cleaner with OAuth exemptions (`rules/privacy_params.json`), ping/CSP beacon & 3rd-party annoyance rules (`rules/annoyances.json`), `alarms`-backed 15-minute pause, 10-portal Turkish cosmetic cleanup, accessible light/dark `color-scheme` popup UI, `omablock-sync-v2` JSON export/import (`--export-browser-sync`, `--import-browser-sync`), `extensions/build-firefox-xpi.sh`, `extensions/FIREFOX_AMO.md`, and `node --test extensions/tests/*.test.mjs`.
- **Omarchy 4.6 3-Tab Control UI (`Panel.qml`, `qml/MainWindow.qml`)**: Reorganized into **Shield & Profiles** (4-profile selector, Turkish & Phishing shields, Live DNS Sinkhole toggle, `DoT-Safe` badge on Kernel Netfilter), **Live DNS Radar** (auto-refreshing zero-PII feed with 1-Click Allow/Block pills), and **Rules & Sync** (custom overrides + Copy/Import Browser Sync JSON).

### Changed

- Zero new Rust crate dependencies (`libc`, `serde`, `serde_json` only).
- Synchronized version `2.0.0` across `manifest.json`, `Cargo.toml`, `Cargo.lock`, `PKGBUILD`, `Panel.qml`, Chrome & Firefox `manifest.json`, and `popup.html`.
- Expanded `.github/workflows/ci.yml` with extension drift checking, Node unit tests, ShellCheck for packaging scripts, and multi-target 3-ruleset validation.

## 1.6.0

### Changed

- Omarchy 4.6 / Qt 6.12 compatibility in `Panel.qml`: imported `qs.Commons as Commons`, replaced all bare `Color.*` references with `Commons.Color.*` / standardized theme tokens (`vertical`, `barSize`, `foreground`, `accent`, `urgent`, `warning`, `textSecondary`, `textTertiary`, `subtleFill`, `hoverFill`, `selectedFill`, `fontFamily`), added vertical bar layout sizing and `barForeground` active/inactive icon coloring, removed all hardcoded surface/text hex colors (including the About modal badge and Buy Me a Coffee button), and unified About modal text to English.
- Removed `"verified": true` from `manifest.json` (and defaulted `pluginVerified` to `false`).
- `qml/theme/Theme.qml` now respects `XDG_STATE_HOME`, uses a single `"JetBrainsMono Nerd Font"` font family, parses colors safely through `Qt.color(...)` inside `try/catch`, and detects light themes via relative luminance (`0.2126*r + 0.7152*g + 0.0722*b < 0.5`) when `mode` is omitted.
- `omablock-dashboard` now preserves Wayland, Hyprland, Qt, DBus, locale, `OMARCHY_PATH`, and full XDG environment variables across `env -i`, prefers `omarchy-shell ozdil.omablock toggle` (`/usr/bin/omarchy-shell`, then `${OMARCHY_PATH}/bin/omarchy-shell`) before `quickshell ipc call`, and supports `--standalone` and `--cli`.
- Added `ShellCheck` to `.github/workflows/ci.yml` and exposed `qs.Commons.Color` in `tests/qml/quickshell_stub.py`.

### Fixed

- `Panel.qml`: added loading, error, sync-pending, and empty custom-rules states; removed hardcoded fallback rule/category counts; guarded `manifestFallbackPath` with `XDG_CONFIG_HOME` / `HOME`; added `safeOpenUrl` (`https://` only); enforced `Text.PlainText`, `clip: true`, and text elision/wrapping; preserved invalid domain input for editing; kept `PanelKeyCatcher` shortcuts from firing over the About modal; handled `Escape` from the domain input; and always cleared `isTesting` in `testProc.onExited`.
- `qml/EngineClient.qml` and `qml/MainWindow.qml`: added `statusError` signal, URI-decoded resolved paths, `isTesting` re-entry guard, `updateProc` result reporting, `Text.PlainText`, `clip: true`, and domain list elision; updated inaccurate `470k+` empty-state copy.
- `omablock-hosts-sync`: tightened `DOMAIN_REGEX` with `\Z` and enforced the 253-character domain limit; switched policy reads/writes and hosts temp writes to `O_NOFOLLOW`/`O_EXCL`/`fchmod`/`fchown`/`fsync`; validated lock fd is a regular file; resolved `nft` and `resolvectl` via a trusted `PATH`; rejected unexpected extra flags on `--apply`.
- `build.sh`, `uninstall.sh`, and `omablock-status`: respected absolute `XDG_STATE_HOME`, rejected symlinked state dir/manifest paths, bounded `uninstall.sh` deletions strictly to `${HOME}/.local/bin/`, and hardened `omablock-status` with `set -euo pipefail` and `realpath`.
- Rust engine: aligned `validate_domain` underscore rules with `omablock-hosts-sync`; added `secure_fs::state_dir()`, `symlink_metadata` dangling-symlink detection, temp-file cleanup on write failure, and `O_NONBLOCK` bounded reads; hardened `KernelNetfilter::read_state_from` and `usb_armor.state` writes; restricted `curl` to HTTPS (`--proto =https --proto-redir =https`) and `temp_download`/`/etc/hosts` reads to `O_NOFOLLOW | O_NONBLOCK`; returned exit code `2` on invalid `--set-auto-update`/`--set-level` values; clamped `--pause` minutes to at least `1`.
- Chrome extension: checked `sender.id` on `runtime.onMessage`, enforced exact `http:`/`https:` URL parsing and `typeof tab.id === 'number'` in `popup.js`, and filtered whitelist entries in `whitelist.js` before `updateDynamicRules`.

## 1.5.1

### Fixed

- Google Play Console (and other Google consoles) could not save changes while the shield was on. Endpoints that sign-in and these consoles need, such as `ogads-pa.googleapis.com` and `play.google.com`, are never blocked now, whatever the upstream lists contain. An explicit blacklist entry still wins.
- Standard mode no longer includes the HaGeZi Ultimate list, which also blocks first-party telemetry that sites depend on. It is now filed under telemetry, so only Aggressive and Ultimate use it. Run `omablock --update` once to re-sort an existing rule cache.

## 1.5.0

### Fixed

- Kernel rules: the `inet omablock` and `inet omablock_blackout` nftables tables are now written correctly and applied through the privileged helper.
- Ultimate mode filters categories like Aggressive mode. DoH blocking honours the `doh_prevention` setting and never blocks a whitelisted DoH domain.
- `/etc/hosts` sync keeps the file's mode and owner, writes atomically, and serialises concurrent privileged runs.
- Every rule, built-in or downloaded, is validated as a domain before it reaches `/etc/hosts`. Invalid entries are skipped and counted.
- Status counts come from the managed hosts block itself, so the panel shows the real number of active rules.
- Restoring the hosts backup turns the shield off, so the next sync does not undo the restore.
- The engine no longer logs owner UIDs when `config.json` is unreadable.
- An unreadable `config.json` (wrong owner, too large, not UTF-8) is never overwritten with defaults; changes are refused until it is fixed.
- `--startup` applies the saved settings under the config lock, so turning protection off while it starts is not undone.
- `uninstall.sh` also lifts an active panic blackout, so DNS is not left blocked.
- The active rule count is correct even when `/etc/hosts` contains non-UTF-8 bytes.
- The look-alike domain alert stays on while any flagged domain is still whitelisted.
- The Chrome extension's service worker applies whitelist changes, so closing the popup mid-toggle cannot leave a site blocked.
- PKGBUILD builds into its own target directory, so a custom `CARGO_TARGET_DIR` or `~/.cargo/config.toml` no longer breaks `makepkg`.

### Added

- `omablock --restore-hosts` restores `/etc/hosts` from the backup taken before the first sync.
- Pause now ends on its own: a `systemd-run --user` timer runs `omablock --expire-pause` when the pause expires.
- Clear exit codes: `0` OK, `1` sync failed, `2` invalid input, `3` integrity unknown, `4` system helper not installed. The panel shows a matching message for each.
- The Chrome / Chromium extension (1.0.6) has an English and Turkish UI, a per-tab badge, no ad flash on load, and no longer needs the `tabs` permission.
- A shared QML client queues engine actions in order, so quick clicks no longer get lost.
- CI runs Rust tests, a full privileged end-to-end test in isolated namespaces, and QML runtime tests under Qt 6.

### Changed

- CI actions are pinned to commit hashes.
- The README describes what each feature actually does: NSS resolution in user space, polkit asking once per session, and USB armor marked experimental.

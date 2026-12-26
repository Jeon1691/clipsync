# ClipSync CLI

[![CI](https://github.com/Jeon1691/clipsync/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Jeon1691/clipsync/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Jeon1691/clipsync?label=release&color=2ea44f)](https://github.com/Jeon1691/clipsync/releases/latest)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Jeon1691/clipsync/badge)](https://scorecard.dev/viewer/?uri=github.com/Jeon1691/clipsync)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16709/badge)](https://www.bestpractices.dev/projects/16709)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=Jeon1691_clipsync&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=Jeon1691_clipsync)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=Jeon1691_clipsync&metric=coverage)](https://sonarcloud.io/component_measures?id=Jeon1691_clipsync&metric=coverage)
[![Security audit](https://github.com/Jeon1691/clipsync/actions/workflows/security.yml/badge.svg?branch=master)](https://github.com/Jeon1691/clipsync/actions/workflows/security.yml)
[![Reproducible build](https://github.com/Jeon1691/clipsync/actions/workflows/reproducible.yml/badge.svg?branch=master)](https://github.com/Jeon1691/clipsync/actions/workflows/reproducible.yml)
[![License: MIT](https://img.shields.io/github/license/Jeon1691/clipsync)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-orange?logo=rust)](Cargo.toml)

End-to-end encrypted clipboard sync for **macOS**, **Linux**, and **Windows**.
Pair two devices with a one-time 6-digit code. After pairing, a background
daemon copies text, images, and files between machines over a zero-knowledge
WebSocket relay.

The relay never sees plaintext, filenames, or encryption keys.

Default relay: `https://clipsync.develicit.dev`  
Override with `CLIPSYNC_RELAY_URL`.

## Install

### macOS and Linux (Homebrew)

```bash
brew install jeon1691/tap/clipsync
```

`clipsync init` runs during `brew install` (and again automatically on first
use if needed). Then:

```bash
clipsync room create
```

Upgrade:

```bash
brew update && brew upgrade jeon1691/tap/clipsync
```

Prebuilt bottles: macOS Apple Silicon and Intel, Linux x86_64 (and arm64 when
the optional Linux arm job succeeds).

### Desktop app

One native window for macOS, Windows, and Linux. It uses the same identity and
login daemon as the CLI.

```bash
cargo run -p clipsync-desktop
```

Create or join a room in the window. After pairing, clipboard sync stays in the
background service (`clipsync daemon`).

### Windows

PowerShell downloads the latest release into `%LOCALAPPDATA%\ClipSync` and adds it to your user PATH:

```powershell
irm https://raw.githubusercontent.com/Jeon1691/clipsync/master/scripts/install-windows.ps1 | iex
clipsync room create
```

winget installs that same zip. From a clone:

```powershell
./scripts/install-windows.ps1 -Winget
```

Or point winget at the checked-in manifests (these target a specific older release; inspect the package version before installing):

```powershell
winget install --manifest .\packaging\winget --accept-package-agreements --accept-source-agreements
```

### iOS and Android (native)

The mobile apps are separate repositories. They use the same pairing protocol
as the CLI via UniFFI (`crates/clipsync-mobile`).

- iOS: [Jeon1691/clipsync-ios](https://github.com/Jeon1691/clipsync-ios)
- Android: [Jeon1691/clipsync-android](https://github.com/Jeon1691/clipsync-android)

See [docs/mobile.md](docs/mobile.md).

### From source

Requires Rust 1.95 or newer. The repository selects the stable toolchain;
run `rustup update stable` before building if your installed version is older.

```bash
cargo install --path crates/clipsync-cli --locked
```

## Quick start

On device A:

```bash
clipsync room create
```

Prints a 6-digit code and returns immediately. Pairing waits in the background
until the other device joins (about 2 minutes). To wait in this terminal:

```bash
clipsync room create --foreground
```

On device B (another machine, or another `CLIPSYNC_HOME`):

```bash
clipsync room join 482913
```

Both devices then show a 6-digit verification code. On device A:

```bash
clipsync room confirm
```

Check that the two codes are the same, then confirm on both devices by typing
the code shown on the other device. At a prompt in a terminal, after the code
is displayed, `yes` is also accepted. If they differ, answer anything else, or
run `clipsync room reject` on A: pairing stops on both devices and nothing is
stored. A mismatch means something other than your device joined, for example
a relay in the middle or someone who guessed the code. With `--foreground`,
device A asks in the same terminal instead of `room confirm`.

For scripts, `clipsync room confirm <CODE>` takes the 6 digits shown on the
other device and checks them against this device's code; `yes` is refused
there, because that command has shown nothing to compare. Likewise, when `room
join` reads its answer from a pipe instead of a terminal, only the digits
confirm. Both print this device's protection line, and under `protection:
REDUCED` they refuse unless you also pass `--accept-reduced-protection` (use
it only with a relay you trust). `--insecure-skip-sas` on `room create` /
`room join` skips the comparison and removes that protection; use it only for
test setups on a relay you trust. Devices on a version without verification
codes still pair, but cannot show a code to compare. Each code is shown with
its protection: `protection: full` when this device ran the commitment round,
`protection: REDUCED` otherwise. Trust matching codes only when both devices
show `protection: full`; otherwise pair only through a relay you trust. Run
`clipsync config set pairing.require_commitment true` on the devices you
create rooms from to refuse pairings without the round.

### Hybrid room keys

New clients pair using SPAKE2 and ephemeral ML-KEM-768 through an updated
relay. To require both, run `clipsync config set pairing.require_pqc true`
before pairing. With the default settings, an older device can still pair
using SPAKE2. Two new clients reject a missing KEM exchange through an old
relay. Upgrade the relay first, then both clients.

Run `clipsync room list` or check `hybrid_pairing` in
`clipsync --json status`. Existing rooms keep their original keys. To get
a hybrid room key, pair again and verify the six digits on both devices.
See [the protocol and scope](docs/protocol.md#hybrid-pairing).

`clipsync init` is optional. Identity is created on Homebrew install and on
first use.

The pairing code is single-use and expires quickly. If join says the code is
unknown or expired, run `clipsync room create` again on device A.

After pairing, copy on either device. The other clipboard updates
automatically. The user daemon starts at login and reconnects after a reboot.

Already paired before this version? Re-register the login service once:

```bash
clipsync daemon restart
```

Manual fallback (works even without the daemon):

```bash
# macOS
pbpaste | clipsync push
clipsync pull | pbcopy

# any OS
kubectl get pods -A | clipsync push
clipsync pull > pods.txt
clipsync push --file ./report.pdf --file ./diagram.png
clipsync pull --wait --output ./inbox
```

Automatic clipboard sync covers text, images, and files on macOS, Linux, and
Windows. `clipsync push --file` / `clipsync pull --output` still work without
the daemon.

## Login and reboot

After a successful `room create` / `room join` (unless `--no-auto-sync`):

| OS | How the daemon comes back |
| --- | --- |
| macOS | LaunchAgent `dev.clipsync.daemon` (`RunAtLoad`, restart on crash). Uses the Homebrew prefix binary so upgrades keep working. |
| Linux | systemd user unit `clipsync.service` (`Restart=always`) plus `~/.config/autostart/clipsync.desktop`. Needs a graphical login (clipboard). |
| Windows | Startup folder `ClipSync.vbs` runs `clipsync daemon run` hidden at logon. |

`clipsync doctor` reports `login_service` when that job is installed.

```bash
clipsync daemon start|stop|restart
clipsync status
```

## Commands

```
clipsync init [--relay-url URL]      # optional; also runs on install and first use
clipsync room create [--ttl 10m] [--no-auto-sync] [--foreground] [--insecure-skip-sas]
clipsync room join <CODE> [--no-auto-sync] [--insecure-skip-sas]
clipsync room confirm [CODE]         # answer the verification code of a background create
clipsync room reject
clipsync room leave --yes
clipsync room list
clipsync push [--type auto|text|image|files] [--file <path>...]
clipsync pull [--copy] [--wait] [--output <dir>]
clipsync watch [--direction both|send-only|receive-only]
clipsync sync pause|resume
clipsync daemon start|stop|restart
clipsync status [--json]
clipsync devices
clipsync config get|set
clipsync doctor
clipsync logs [--follow]
```

Global flags: `--json`, `--yes`, `--non-interactive`.

`room create` waits in the background by default. `--foreground` / `--wait`
blocks until the joiner arrives.

## Environment

| Variable | Purpose |
| --- | --- |
| `CLIPSYNC_RELAY_URL` | Relay base URL (default `https://clipsync.develicit.dev`); must be `https://` unless the host is loopback |
| `CLIPSYNC_ALLOW_INSECURE_RELAY` | Set to `1` to allow a plaintext `http://` relay on a non-loopback host (logged as a warning; pairing codes and tokens are then sent unencrypted) |
| `CLIPSYNC_HOME` | Isolated data/config root (useful for two devices on one machine) |
| `CLIPSYNC_CA_FILE` | Extra PEM bundle of private/self-signed CAs |
| `CLIPSYNC_NO_DAEMON` | Set to `1` to skip auto-starting the login daemon |

## Corporate TLS

HTTPS is verified with the **OS trust store** (macOS Keychain, Windows
certificate store, Linux system CAs). If the system browser can open
`https://clipsync.develicit.dev` after the company root is trusted, ClipSync
should too.

If you have the private CA as a PEM file instead:

```bash
export CLIPSYNC_CA_FILE=/path/to/company-root.pem
clipsync doctor
clipsync room create
```

`clipsync doctor` shows `tls.verifier: platform` and any `ca_file`.

## Security

- SPAKE2 balanced PAKE; the 6-digit code is only a one-time password
- Mutual key confirmation bound to protocol version, session, device IDs, and SPAKE2 transcript
- 6-digit verification code compared on both devices before anything is stored; it catches a guessed code or a relay in the middle. A commitment round keeps a relay from searching offline for matching codes when both devices show `protection: full`; without it (an older device or relay) the screen says `protection: REDUCED`, and `pairing.require_commitment` refuses such pairings (see docs/security.md)
- AES-256-GCM payloads, HKDF-SHA-256, X25519 device identity
- Noise `KK` handshake on reconnect
- The relay queues only the latest offline text for up to 60 seconds. Images and files use online-only 256 KiB chunks. Set outgoing message lifetime with `clipsync config set sync.ttl_secs 30` (10–300 seconds, default 60).
- Pairing code TTL 120s, 3 attempts, single joiner
- Identity in a 0600 file, plus macOS Keychain / Windows Credential Manager when available
- Clients refuse plaintext `http://`/`ws://` relays except on loopback (`127.0.0.0/8`, `::1`, `localhost`) unless `CLIPSYNC_ALLOW_INSECURE_RELAY=1`; URLs without a scheme are rejected

See [docs/security.md](docs/security.md) and [docs/protocol.md](docs/protocol.md).

## Self-hosted relay

The Compose example explicitly enables HTTP on host loopback for local use.
The relay otherwise requires TLS certificate/key files at startup; see the
self-hosting guide for direct HTTPS/WSS and production proxy deployment.

```bash
docker compose up
export CLIPSYNC_RELAY_URL=http://127.0.0.1:7600
clipsync room create
```

See [docs/self-hosting.md](docs/self-hosting.md).

## Layout

```
crates/
  clipsync-cli          # `clipsync` binary
  clipsync-mobile       # UniFFI for iOS / Android
  clipsync-relay        # `clipsync-relay` binary
  clipsync-core         # pairing + sync engine
  clipsync-crypto       # SPAKE2, Noise, AEAD
  clipsync-protocol     # frames, limits, codec
  clipsync-clipboard    # macOS / Linux / Windows adapters
  clipsync-transport    # WSS client (OS TLS roots)
  clipsync-transfer     # chunking + staging
  clipsync-storage      # keychain / 0600 files
  clipsync-daemon       # launchd / systemd / Windows logon + IPC
```

## License

MIT. See [LICENSE-MIT](LICENSE-MIT).

# Vela · Self-Hosted Encrypted Mesh Networking & Central Control

<p align="center"><img src="assets/brand/vela.svg" width="80" height="80" alt="Vela three-star sail mark"/></p>

An independently evolved encrypted mesh networking platform (rebranded from the downstream EasyTier adaptation), providing static Linux `vela-core`, `vela-cli`, and `vela-web` (with embedded React console), plus desktop (Windows / macOS) and Android clients with embedded Core.

[![Build packages](https://github.com/alniyata-firefly/Vela/actions/workflows/packages.yml/badge.svg)](https://github.com/alniyata-firefly/Vela/actions/workflows/packages.yml)
[![Source checks](https://github.com/alniyata-firefly/Vela/actions/workflows/checks.yml/badge.svg)](https://github.com/alniyata-firefly/Vela/actions/workflows/checks.yml)
[![LGPL-3.0](https://img.shields.io/github/license/alniyata-firefly/Vela)](LICENSE)

[简体中文](README.md) | [English](README_EN.md)

[Releases](https://github.com/alniyata-firefly/Vela/releases) · [Builds](https://github.com/alniyata-firefly/Vela/actions/workflows/packages.yml) · [Installation](docs/installation.md) · [Issues](https://github.com/alniyata-firefly/Vela/issues)

## Key Features

- **Built-in Linux XDP / TC-BPF UDP Relay Fast-Path:** Pure-Rust ELF64 BPF loader + `SYS_bpf` / RTNETLINK attacher (zero `libbpf` or `bpffs` dependency) supporting `auto` (L2 TC-BPF), `xdp` (L1 Native `XDP_DRV` with automatic L2 TC-BPF fallback), `tc`, and `off`, plus a runtime Watchdog that automatically recovers from silent `XDP_REDIRECT` blackholes. Gracefully falls back to L4 userspace on non-Linux or unprivileged hosts, reducing transit relay userspace CPU from saturation to near 0%.
- **Central Management Console:** Device enrollment, management access tokens, Noise_NK controller authentication, managed networks and members, per-device ACLs, live server logs and host resource telemetry, and node-acknowledged configuration reconciliation.
- **Frosted-Glass React Console:** Built with React 19, TypeScript, and Vite featuring floating frosted-glass surfaces, a three-way Light / System / Dark theme switch, pill non-filled buttons, Simplified Chinese / English localization, HarmonyOS Sans SC + Inter typography, and the Vela three-star sail brand mark.
- **Dual-Stack & Adaptive Transport:** Independent IPv6 / IPv4 selection per peer pair, automatic or manual uplink interface policies, relay DPLPMTUD, dual-stack MSS clamping, adaptive UDP FEC, Zstd / LZO compression reuse, and multi-instance support.
- **Seamless Upgrade Compatibility:** Retains local TOML/CLI networking and preserves wire-level protocol headers, Noise_NN / Noise_NK management prologues, SQLite database schema (`et.db`), and Android `applicationId` so existing nodes and mobile clients continue working without reinstallation.

See [connectivity and configuration semantics](docs/central-network-connectivity.md), [uplink selection](docs/uplink-interface-policy.md), and [installation & migration](docs/installation.md) for details.

## Screenshots

Rendered from the `v3.0.0` React console using anonymized RFC 5737 example data:

| Console Overview (Light) | Console Overview (Dark) |
| --- | --- |
| ![Console Overview Light](docs/images/console/overview.png) | ![Console Overview Dark](docs/images/console/overview-dark.png) |
| Networks | Sign-in |
| ![Networks](docs/images/console/networks.png) | ![Sign-in](docs/images/console/login.png) |

## Packages

Current source version: **3.0.0**. Every build ships with its source commit, `SHA256SUMS`, and `build-manifest.json`.

| Platform | Packages built by this repository |
| --- | --- |
| Linux x86_64 / ARM64 | Static musl `vela-core`, `vela-cli`, and `vela-web` with embedded React assets (`.tar.gz`) |
| Windows x64 | `vela-gui` embedding Core (NSIS / MSI installers) |
| macOS Intel / Apple Silicon | `vela-gui` embedding Core (DMG / `.app.tgz`) |
| Android ARM64 | Signed APK embedding Core (retains existing `applicationId` and signing key for in-place upgrades) |
| Web | React static bundle for standalone hosting against `vela-web` |

Download published releases from [Releases](https://github.com/alniyata-firefly/Vela/releases) and verify `SHA256SUMS` against `build-manifest.json`. See [docs/installation.md](docs/installation.md) for setup, BPF relay options, and rolling migration from EasyTier.

## Centrally Managed Enrollment

1. Deploy `vela-web` and sign in to the embedded console.
2. Issue a **device management access token**.
3. Configure the management server URL and token in the client, or run:

```sh
sudo ./vela-core --config-server 'udp://vpn.example.com:22020/YOUR_DEVICE_TOKEN'
```

4. Confirm the device appears online in the console, add it to a network, and verify its applied status.

## Self-Managed Networking & BPF Relay

Linux relay nodes enable `--bpf-relay-mode auto` by default (configurable via `--bpf-relay-mode auto|xdp|tc|off` or `ET_BPF_RELAY_MODE`):

```sh
# Node A / Relay
sudo ./vela-core --network-name example-net --network-secret CHANGE_ME \
  --ipv4 10.144.144.1 --rpc-portal 127.0.0.1:15888 --listeners udp://0.0.0.0:11010

# Node B
sudo ./vela-core --network-name example-net --network-secret CHANGE_ME \
  --ipv4 10.144.144.2 --rpc-portal 127.0.0.1:15888 --peers udp://node-a.example.com:11010
```

Inspect runtime state with `./vela-cli peer`, `./vela-cli route`, and `./vela-cli stats`.

## Development

Builds use Rust 1.95, Node.js 22, and pnpm 10.12.4 with locked dependencies.

- [Documentation Index](docs/README.md)
- [GitHub Actions & Signing](docs/github-actions.md)
- [Contributing](CONTRIBUTING.md)
- [React Web](vela-web/frontend/README.md) / [React GUI](vela-gui/README.md)
- [Core Architecture](docs/core-architecture.md)

Active interfaces live in `vela-web/frontend` and `vela-gui/src/react`, sharing protocol types via `vela-web/frontend-lib`. Linux eBPF relay sources live in `vela/bpf/` (`scripts/build-bpf.sh`). Archived upstream workflows live in [`.github/upstream-workflows`](.github/upstream-workflows/README.md).

## Provenance & License

Derived from **[EasyTier/EasyTier](https://github.com/EasyTier/EasyTier)** (baseline [`8b7f1f0196edb5b580829ed5f135050fb5853478`](https://github.com/EasyTier/EasyTier/commit/8b7f1f0196edb5b580829ed5f135050fb5853478), 2026-10-05, v2.7.0), preserving core wire protocols, native integrations, and contribution history under **[GNU LGPL v3](LICENSE)**.

HarmonyOS Sans SC and Inter retain their respective [HarmonyOS font license](vela-web/frontend/public/fonts/LICENSE-HarmonyOS-Sans.txt) and [SIL OFL 1.1](vela-web/frontend/public/fonts/LICENSE-Inter-GoogleFonts.txt); see [provenance.json](vela-web/frontend/public/fonts/provenance.json).

# XuanArmor

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="design/xuanarmor-wordmark-dark.svg" />
    <img src="design/xuanarmor-wordmark.svg" alt="XuanArmor · 玄甲" width="560" />
  </picture>
</p>


> Formerly eShield; the project was renamed to **XuanArmor** in v0.5.2. The executable, systemd unit, config path (`/etc/xuanarmor`) and `XUANARMOR_*` environment variables are unchanged, so existing deployments and upgrade paths keep working.

[中文](README.md) | English

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

XuanArmor is a host-level L3-L4 network protection system built on eBPF/XDP. It drops SYN flood, UDP flood, ICMP flood, scanning, and connection-exhaustion traffic before packets enter the Linux network stack. The project is implemented in Rust and includes an eBPF data plane, a userspace control plane, a distributed policy hub, a web console, a CLI, and a TUI.

## Console preview

The built-in web console is a **single-file SPA** embedded into the binary (no static assets to deploy).
It uses design system v4 "Ink Armor": dark-first (light "Frost Armor" theme available), depth through
**five surface layers** instead of stacked borders, **color only for stance** (blade-cyan = interactive /
passed, red = dropped, amber = challenged, jade = healthy) and tabular, right-aligned numbers.
Navigation is grouped by task — Command / Investigate / Intercept / Platform — with a shared skeleton of
tabs + toolbar + bulk bar + table + detail drawer.

| Overview · posture (under attack) | Analytics · traffic & drops |
|---|---|
| ![Overview](docs/screenshots/console-overview.png) | ![Analytics](docs/screenshots/console-analytics.png) |

| Attack events | Lists · black / white / IP groups |
|---|---|
| ![Events](docs/screenshots/console-attacks.png) | ![Lists](docs/screenshots/console-lists.png) |

| Rules · port ACLs / L7 signatures | Protection projects |
|---|---|
| ![Rules](docs/screenshots/console-rules.png) | ![Projects](docs/screenshots/console-orchestrate.png) |

| Audit log (hash chain) | Settings · theme & density |
|---|---|
| ![Audit](docs/screenshots/console-audit.png) | ![Settings](docs/screenshots/console-settings.png) |

| Light theme "Frost Armor" | Login |
|---|---|
| ![Light theme](docs/screenshots/console-overview-light.png) | ![Login](docs/screenshots/console-login.png) |

Highlights:

- **Overview**: one-sentence posture, inbound / dropped / block-rate figures, a scrubbing flow diagram
  (inbound → XuanArmor → passed / dropped, width scales with live traffic), threat line when danger ≥ L1,
  plus trend chart, drop-reason composition, top attackers, module status, effectiveness and map water level.
- **Analytics**: the only look-back page — 15m / 1h / 6h / 24h / 7d / 30d windows (kept in the URL and shared
  with Overview), window-incremental reason composition, per-bucket breakdown, CSV export.
- **Investigate**: attack events (aggregated / per-packet, time window, bulk block, IP profile drawer),
  packet samples (ASCII / hex first packet), audit log (actor / object / result, chain verification, SSE).
- **Intercept**: lists (blacklist / whitelist / IP groups / GeoIP & ASN / intel feeds), rules (port ACLs,
  L7 signatures), protection projects (PASS / DROP / DEFEND with tri-state module inheritance).
- **Platform**: nodes & Hub, settings (guard defaults, runtime, tokens, notifications, appearance, about).
- **Interaction**: ⌘K / Ctrl+K command palette, `g`-prefixed navigation, `r` to refresh; `j/k`, `x`, `b`,
  `Enter` inside attack events; all lists are server-paginated.
- **Charts**: hand-written SVG (no ECharts); high-variance series are bucket-aggregated, adaptively smoothed
  and drawn with a min/max envelope band, so integer jitter at low traffic no longer looks like dense hairlines.
  All motion is hand-written and zero-dependency, disabled under `prefers-reduced-motion`.
- The single-file bundle is **~487KB (185KB gzipped, Geist fonts inlined)**; runtime deps are just Vue and vue-router.

### Hub console

`xuanarmor-hub` ships its own zero-build console (`/` and `/login`) sharing the same v4 tokens: KPIs
(shared policies / registered nodes / online nodes / audit-chain status), node heartbeats, searchable and
reason-filtered shared blocklist, confirm-before-unblock, 5s refresh, and a token kept only in sessionStorage.

![Hub console](docs/screenshots/hub-dashboard.png)

## Quick Start (One-Command Install)

```bash
curl -fsSL https://raw.githubusercontent.com/BlkSword/XuanArmor/main/scripts/install.sh | sudo bash
```

- Installs the **latest release**, auto-detects the active NIC and writes `/etc/xuanarmor/config.toml`.
- Open `http://<server-ip>:8720` for the console (run `sudo xuanarmor reset-token` for the first login token).
- Verify: `curl -s http://127.0.0.1:8720/ready` returning `200` means the daemon is ready and XDP is attached.

Variants:

```bash
# pin a version
curl -fsSL https://raw.githubusercontent.com/BlkSword/XuanArmor/main/scripts/install.sh | sudo bash -s -- --version 0.5.1
# install without starting (edit config first)
curl -fsSL https://raw.githubusercontent.com/BlkSword/XuanArmor/main/scripts/install.sh | sudo bash -s -- --no-start
# build from source
curl -fsSL https://raw.githubusercontent.com/BlkSword/XuanArmor/main/scripts/install.sh -o /tmp/install.sh && sudo bash /tmp/install.sh --build
```

Requirements: Linux kernel >= 5.10 with BTF, root privileges; >= 512MB RAM recommended.

## Table of Contents

- [1. Overview](#1-overview)
- [2. Capabilities](#2-capabilities)
- [3. Architecture](#3-architecture)
- [4. Requirements](#4-requirements)
- [5. Build and Installation](#5-build-and-installation)
- [6. Quick Start](#6-quick-start)
- [7. Configuration](#7-configuration)
- [8. Runtime Operations](#8-runtime-operations)
- [9. Distributed Hub](#9-distributed-hub)
- [10. Observability](#10-observability)
- [11. Performance](#11-performance)
- [12. Testing](#12-testing)
- [13. Project Structure](#13-project-structure)
- [14. Security Boundaries and Limitations](#14-security-boundaries-and-limitations)
- [15. Documentation](#15-documentation)
- [16. License](#16-license)

## 1. Overview

> **v0.5.4 (2026-11-15)**: console big-data governance (server-side pagination, gzip, downsampling,
> map-watermark alerts), new `xuanarmor tune` kernel receive-path tuning, installer-side XDP mode
> pre-check, and console tokens shortened to 12 characters.
>
> **v0.5.2 (2026-10-31)**: seamless upgrade. The XDP program is attached as a BPF link pinned to bpffs, so it keeps
> filtering while the process restarts; the new process replaces it atomically, with no data-plane gap.
> Adds `xuanarmor upgrade` (backup, health check, automatic rollback), `xuanarmor detach`, SO_REUSEPORT web listener
> and graceful shutdown.
> **v0.5.0 (2026-10-31)**: productization and capability completion. Fixes spoofed-source and IPv4 fragment bypasses
> (per-destination-port rate limiting is now on by default, plus a new `[xdp].fragment_policy`),
> adds `[rate_limit].block_mode = hard|soft`, startup memory preflight, read-only tokens (RBAC-lite),
> tamper-evident audit hash chain, and eBPF map usage observability.
> See [CHANGELOG.md](CHANGELOG.md) and [docs/capability-boundaries.md](docs/capability-boundaries.md).

XuanArmor attaches filtering logic to the XDP hook at the NIC driver layer. Packets are parsed, matched, and dropped before they reach the kernel network stack, preventing malicious traffic from consuming stack, connection-table, and application resources.

The system is designed as a **host-level first line of defense** for single hosts, edge nodes, origin servers, game servers, and internal services. It does not replace cloud scrubbing, CDN protection, or carrier-grade DDoS mitigation, and it cannot exceed the physical link bandwidth.

Components:

| Component | Description |
|---|---|
| `xuanarmor-ebpf` | XDP/eBPF data plane for per-packet parsing, rule matching, dropping, TCP RST, and SYN cookie responses. |
| `xuanarmor` | Userspace control plane for configuration, API, web console, TUI, persistence, audit, alerting, and Hub synchronization. |
| `xuanarmor-common` | Shared structs, constants, and pure functions used by both data and control planes. |
| `xuanarmor-hub` | Distributed policy aggregation service for node registration, policy sharing, and per-node tokens. |
| `xtask` | Build task wrapper that pins the eBPF toolchain and target. |

## 2. Capabilities

### 2.1 Data Plane

| Capability | Description |
|---|---|
| eBPF/XDP early filtering | Drop decisions are made at the NIC driver layer without entering the kernel network stack. |
| CIDR allowlist | LPM trie based, supports IPv4/IPv6; allowlisted traffic passes as early as possible. |
| Dynamic blocklist | LRU hash based, supports permanent and time-limited blocks with automatic expiry. |
| Per-IP rate limiting | Exponentially decaying sliding window for burst detection; `block_mode = hard/soft` controls whether over-limit sources are blocked. |
| Per-destination-port rate limiting | Protocol + destination-port aggregation, **enabled by default since v0.5.0**, for defeating source-IP rotation. |
| Fragment policy | IPv4 non-first fragments: `pass` / `rate_limit` (default) / `drop`, closing the "skip all L4 modules" bypass. |
| UDP/ICMP flood protection | Per-IP and per-port rate suppression for connectionless traffic (soft mode avoids blocking). |
| Port/protocol ACL | Supports `tcp`, `udp`, `icmp`, `icmpv6`, `any`, port ranges, and wildcards. |
| SYN cookie proxy | Returns SYN-ACK cookies for IPv4 TCP SYN floods and admits clients after ACK validation. |
| TCP RST response | Replies with RST for dropped TCP connections to reduce client retransmission buildup. |
| GeoIP/ASN filtering | Country/ASN allow or block based on CSV CIDR lists with configurable `default_action`. |
| Threat intelligence | Periodic synchronization of external feeds into blocklists or allowlists. |
| L7 fingerprint scanning | Inspects the first TCP payload bytes to identify scanning and probing behavior. |
| Connection tracking / CC defense | Optional half-open connection counter; only SYN/ACK/RST access the map. |
| Protection projects | Policy groups by destination IPv4, port, and protocol with PASS, DROP, and DEFEND actions. |
| Adaptive thresholds | Time-window event aggregation with extended blocking for repeat offenders. |
| Trust Score | Bidirectional IP reputation; PASS increases score, DROP decreases it, rate thresholds are modulated. |
| Danger Signal | Global defense level and threshold adjustment based on system load and attack intensity. |
| Packet sampling log | Sampled DROP packet reporting for forensics and troubleshooting. |

### 2.2 Control Plane and Operations

| Capability | Description |
|---|---|
| Web console | Vue 3 + TypeScript single-file SPA (`console/`), follows system light/dark theme, command palette, high-density tables. |
| CLI and TUI | `xuanarmor start/status/block/unblock/reload/check/tui/reset-token/upgrade/detach/tune`. |
| Configuration reload | Reload through `SIGHUP` or `systemctl reload` without restarting XDP. |
| Authentication and RBAC-lite | Optional Bearer token; v0.5.0 adds a read-only token (GET/HEAD only); loopback requests bypass token validation. |
| Persistence | Dynamic rules and time-series metrics are stored in redb and restored after restart. |
| Audit | Memory or JSON Lines audit backend with a `seq`/`prev_hash`/`hash` chain, SSE streaming, CSV export, and `GET /api/audit/verify` tamper detection. |
| Metrics | Prometheus `/metrics`, JSON `/api/stats`, and map usage via `/api/map-usage`. |
| Install lifecycle | `scripts/install.sh` supports `--version`, `--sha256`, `--rollback`, and `--uninstall`; upgrades back up the current install first. |
| Alerting | Webhook alerts with threshold and cooldown configuration. |
| Distributed policy | Hub aggregates policies across nodes; supports master token and per-node tokens. |
| Kernel compatibility | Pinned `nightly-2026-07-31` and `bpf-linker 0.10.4`; `XUANARMOR_XDP_MODE=skb` for virtual NICs. |
| XDP mode pre-check | The installer inspects `ethtool -k` to predict whether native XDP is possible; when `rx-gro-hw` is `[fixed]` it warns that only generic is available and sets performance expectations (v0.5.4). |
| Kernel receive-path tuning | `xuanarmor tune` picks a strategy per attach mode: RPS/RFS for generic, IRQ affinity for native, NAPI budget in both; supports `--dry-run` / `--revert` / `--json` (v0.5.4). |

## 3. Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│ Management                                                   │
│ Web console (axum) │ CLI (clap) │ TUI (ratatui)              │
└──────────────────────────────┬───────────────────────────────┘
                               │ REST API / SSE / config watch
┌──────────────────────────────▼───────────────────────────────┐
│ Control plane (Rust userspace)                               │
│ Config │ Events │ Adaptive │ Persistence │ Metrics │ Audit   │
└──────────────────────────────┬───────────────────────────────┘
                               │ BPF maps / ring buffer
┌──────────────────────────────▼───────────────────────────────┐
│ Data plane (eBPF/XDP)                                        │
│ Parse → Allowlist → Port ACL → Blocklist → Projects → GeoIP  │
│ → Connection tracking → TCP (SYN cookie/flood) → UDP/ICMP    │
│ → L7 fingerprint → Rate limit → Trust/stats → Decision       │
└──────────────────────────────────────────────────────────────┘
```

Packet journey, BPF map layout, and state machines are documented in [docs/architecture.md](docs/architecture.md).

## 4. Requirements

### 4.1 Runtime

- Linux kernel 5.10 or later with BTF enabled:

  ```bash
  ls /sys/kernel/btf/vmlinux
  ```

- root privileges or the following capabilities: `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_PERFMON`, `CAP_IPC_LOCK`.
- An XDP-capable NIC. SKB generic mode is recommended for virtual NICs.
- Memory: 1GB recommended, 512MB minimum (`[limits]` refuses to start below 256MB by default;
  see [docs/capacity-planning.md](docs/capacity-planning.md)).

### 4.2 Build

- Stable Rust toolchain for userspace and Hub builds.
- Nightly toolchain pinned to `nightly-2026-07-31` for eBPF builds, with `rust-src` and `clippy` components.
- `bpf-linker 0.10.4`.
- clang/LLVM, libelf, and musl toolchain.
- `x86_64-unknown-linux-musl` Rust target.

The build toolchain can be overridden with environment variables:

| Variable | Purpose |
|---|---|
| `XUANARMOR_EBPF_TOOLCHAIN` | Override the nightly toolchain used for eBPF builds. |
| `XUANARMOR_XDP_MODE` | Set to `skb` or `generic` to force SKB generic attach mode. |
| `XUANARMOR_INTERFACE` | Override the interface from the configuration file. |
| `XUANARMOR_ALLOW_LOW_MEMORY` | Set to `1` to skip the `[limits].refuse_memory_mb` startup check (not recommended). |
| `XUANARMOR_ASSUME_TLS_PROXY` | Set to `1` when TLS is terminated by a reverse proxy, silencing the plaintext-HTTP warning. |

Windows hosts cannot build or run the project directly. Build and test on WSL2, a Linux virtual machine, or a Linux cloud host.

## 5. Build and Installation

### 5.1 Installer

```bash
sudo bash scripts/install.sh --build
```

The installer performs the following steps:

1. Build the eBPF program with the pinned nightly toolchain.
2. Build the userspace binary with the musl target.
3. Install `xuanarmor` to `/usr/local/bin`.
4. Create `/etc/xuanarmor/config.toml` (an existing config is never overwritten on upgrade).
5. Install and enable the systemd service.

Upgrade, rollback, and uninstall (v0.5.0):

```bash
# Upgrade to a specific version; the current install is backed up first
sudo bash scripts/install.sh --version 0.5.8
sudo bash scripts/install.sh --version 0.5.8 --sha256 <official-sha256>

# Roll back to the latest backup (or a specific backup directory)
sudo bash scripts/install.sh --rollback
sudo bash scripts/install.sh --rollback /var/lib/xuanarmor/backup/20261030-090000

# Uninstall (config and data are kept by default; --purge removes them)
sudo bash scripts/install.sh --uninstall
sudo bash scripts/install.sh --uninstall --purge
```

See [docs/operations.md](docs/operations.md) for the full procedure.

### 5.2 Manual Build

```bash
export XUANARMOR_EBPF_TOOLCHAIN=nightly-2026-07-31

cargo xtask build-ebpf
cargo build --package xuanarmor --target x86_64-unknown-linux-musl --release
cargo build --package xuanarmor-hub --release
```

Artifacts:

```text
target/x86_64-unknown-linux-musl/release/xuanarmor
target/release/xuanarmor-hub
target/bpfel-unknown-none/release/xuanarmor
```

The eBPF object is embedded into the userspace binary through `include_bytes_aligned!`, so deployment only requires the userspace executable.

## 6. Quick Start

### 6.1 Minimal Configuration

```toml
interface = "eth0"
web_bind = "0.0.0.0:8720"
api_token = "replace-with-a-random-token"
# readonly_token = "replace-with-another-random-token"   # read-only token (optional, v0.5.0)

whitelist = ["10.0.0.0/8"]
blacklist = []

[xdp]
mode = "auto"
fragment_policy = "rate_limit"   # v0.5.0 default: aggregate-rate-limit non-first fragments

[rate_limit]
enabled = true
threshold = 2000                 # burst credit; ~2500pps sustained per IP
tick_ms = 100
decay_num = 7
decay_den = 8
block_duration_s = 120
block_mode = "hard"              # hard=blocklist (default); soft=drop only (NAT exits)

[port_rate_limit]
enabled = true                   # on by default since v0.5.0 (anti source-IP rotation)
threshold = 2000
tick_ms = 100

[limits]
min_memory_mb = 512
refuse_memory_mb = 256

[syn_proxy]
enabled = false                  # experimental feature, disabled by default

[conn_track]
enabled = false
threshold = 20
window_ms = 10000
```

A complete example is available in [packaging/config.example.toml](packaging/config.example.toml).

### 6.2 Start

```bash
sudo xuanarmor start --config /etc/xuanarmor/config.toml
```

The console listens on `http://<host>:8720/` by default. When `api_token` is not set, the system generates a random token and prints its prefix in the log. Use `xuanarmor reset-token` to rotate it.

### 6.3 systemd

```bash
sudo systemctl start xuanarmor
sudo systemctl status xuanarmor
sudo systemctl stop xuanarmor
sudo systemctl reload xuanarmor
sudo journalctl -u xuanarmor -f
```

`reload` sends `SIGHUP` and reloads the configuration without detaching XDP.

### 6.4 Virtual NIC Test Mode

Native XDP_TX on veth and similar virtual NICs can trigger kernel issues. Use SKB mode in test environments:

```bash
XUANARMOR_XDP_MODE=skb sudo xuanarmor start --config /etc/xuanarmor/config.toml
```

Integration test scripts use `XUANARMOR_TEST_XDP_MODE=skb` to run all instances in SKB mode.

## 7. Configuration

The default configuration path is `/etc/xuanarmor/config.toml`.

| Section / field | Purpose |
|---|---|
| `interface` | NIC used for XDP attach. |
| `web_bind` | Web/API listen address, default `0.0.0.0:8720`. |
| `api_token` | Read-write bearer token; a random token is generated when unset. |
| `readonly_token` | **v0.5.0**: read-only token, GET/HEAD/OPTIONS only; write methods return 403. |
| `whitelist` / `blacklist` | Static CIDR allowlist and permanent blocklist loaded at startup. |
| `[xdp]` | XDP attach strategy (`mode`, `disable_offloads`, `auto_reattach`) and `fragment_policy` (v0.5.0). |
| `[limits]` | **v0.5.0**: startup memory preflight (`min_memory_mb` warning, `refuse_memory_mb` refusal). |
| `[rate_limit]` | Per-IP exponentially decaying rate limit, block duration, and `block_mode` (hard/soft, v0.5.0). |
| `[port_rate_limit]` | Fixed-window limit by protocol and destination port, **enabled by default since v0.5.0**. |
| `[syn_proxy]` | IPv4 SYN cookie proxy switch (experimental, disabled by default). |
| `udp_flood_enabled` / `icmp_flood_enabled` | Top-level connectionless flood protection switches. |
| `[l7_scan]` | TCP first-payload fingerprint matching (not a WAF). |
| `[adaptive]` | Automatic blocking window and threshold for repeat offenders. |
| `[geoip]` | Country/ASN allow or block based on CSV CIDR lists. |
| `[threat_intel]` | External threat intelligence feed synchronization. |
| `[trust_score]` | Bidirectional IP reputation and divisor configuration. |
| `[danger_signal]` | System danger level monitoring and threshold adjustment. |
| `[conn_track]` | Optional connection tracking and half-open CC defense. |
| `[port_acl]` | Port and protocol allow/drop rules. |
| `[protection_projects]` | Protection groups by destination IPv4, port, and protocol. |
| `[packet_log]` | DROP packet sampling log. |
| `[hub]` | Distributed Hub synchronization. |
| `timeseries_retention_days` | Time-series retention period. |
| `[audit]` | Audit backend and file rotation; **v0.5.0** file backend is hash-chained and verifiable via `/api/audit/verify`. |
| `alert_webhook_url` / `alert_webhook_type` / `alert_threshold_dps` / `alert_cooldown_s` | Webhook alert address, type, threshold, and cooldown (top-level fields). |

Constraints:

- `protection_projects.target_ips` must not be empty and must contain at least one IPv4 target. The data plane matches exact IPv4 addresses; CIDRs are expanded by the control plane with a minimum prefix of `/24`. Project policy capacity is 8192 entries.
- `port_acl` supports up to 32 entries and `l7_scan.patterns` supports up to 8 entries. These limits satisfy the kernel 7.0 verifier instruction processing limit.
- `conn_track.threshold` and `conn_track.window_ms` must be greater than zero.

## 8. Runtime Operations

### 8.1 CLI Commands

```bash
# Start the daemon
sudo xuanarmor start --config /etc/xuanarmor/config.toml

# Local status
xuanarmor status

# Block an IP; duration 0 means permanent
xuanarmor block 192.0.2.1 --duration 300

# Unblock an IP
xuanarmor unblock 192.0.2.1

# Reload configuration
xuanarmor reload

# Validate configuration
xuanarmor check --config /etc/xuanarmor/config.toml

# Start TUI
xuanarmor tui

# Remote API
xuanarmor status --endpoint http://xuanarmor-host:8720
xuanarmor block 192.0.2.1 --endpoint http://xuanarmor-host:8720

# Rotate console token (12 hex chars; written back to config.toml)
xuanarmor reset-token

# Kernel receive-path tuning: preview, apply, revert
sudo xuanarmor tune --dry-run
sudo xuanarmor tune
sudo xuanarmor tune --revert
```

### 8.2 Authentication and Roles

- When `api_token` is configured, the dashboard, `/api/*`, and `/metrics` require `Authorization: Bearer <token>`.
- Local CLI requests from loopback addresses bypass token validation.
- With `readonly_token` (v0.5.0), requests may only use `GET`/`HEAD`/`OPTIONS`; write methods return 403.
  `GET /api/auth/check` returns `{"role":"admin"|"readonly"}`. The read-only token is intended for
  monitoring scrapers and read-only dashboards and cannot be used to log into the console.
- The web console provides a `/login` page that stores the token in a cookie for browser sessions.
- Console tokens are **12 hex characters** (since v0.5.4; previously 64) for easier manual entry.
  `xuanarmor reset-token` writes the new token back to the config file, so it survives a restart.
- Changing `api_token` / `readonly_token` requires a service restart.

### 8.3 Reload

```bash
sudo systemctl reload xuanarmor
sudo kill -HUP $(pidof xuanarmor)
```

### 8.4 XDP Mode and Kernel Tuning

XuanArmor supports two XDP attach modes with roughly a **3x performance difference**:

| Mode | Execution point | Relative performance |
|---|---|---|
| `native` (driver) | NIC driver NAPI context, before `sk_buff` allocation | baseline |
| `generic` (SKB mode) | After `sk_buff` allocation, generic kernel XDP path | about 1/3 of native |

The installer pre-checks this automatically. To check manually:

```bash
ethtool -k eth0 | grep -E 'rx-gro-hw|rx-checksumming'
```

- `rx-gro-hw: on [fixed]` means **generic only**. The host implements GRO_HW/CSUM in a way the
  guest cannot disable (`ethtool -K eth0 rx-gro-hw off` is rejected); changing the instance type is
  the only fix.
- `rx-gro-hw: off`, or `on` without `[fixed]`, means native XDP is available.

For generic mode, `xuanarmor tune` raises throughput. It selects a strategy from the current attach
mode and records the original values in `<store_path dir>/tune-state.json`, so `--revert` restores
everything:

```bash
# Print the plan without changing anything
sudo xuanarmor tune --dry-run

# Apply (auto-detects generic / native)
sudo xuanarmor tune

# JSON output for orchestration and audits
sudo xuanarmor tune --json

# Restore every change (sysctl / RPS / RFS / IRQ affinity)
sudo xuanarmor tune --revert
```

| Mode | Knobs |
|---|---|
| generic | RPS (`rps_cpus` across all online CPUs), RFS (`rps_flow_cnt`, `net.core.rps_sock_flow_entries`), NAPI budget (`netdev_budget` / `netdev_budget_usecs` / `netdev_max_backlog`) |
| native | Per-RX-queue IRQ affinity (`/proc/irq/N/smp_affinity_list`), NAPI budget |

Measured on 2 vCPU / single RX queue / generic with four concurrent UDP flooders: dropped pps rose
from **76,442 to 87,462 (+14.4%)**. The gain grows with queue count and CPU count.

> `tune` only adjusts kernel receive-path parameters; it does not change the attach mode, which is
> determined by `[xdp].mode` and driver capability. Full methodology and data are in
> [docs/benchmark.md](docs/benchmark.md).

## 9. Distributed Hub

`xuanarmor-hub` aggregates and distributes policies across nodes.

### 9.1 Start the Hub

```bash
xuanarmor-hub --bind 0.0.0.0:9930 --token "master-token"
```

A TLS termination layer such as nginx or Caddy should be deployed in front of the Hub in production.

### 9.2 Per-Node Tokens

```bash
xuanarmor-hub --bind 0.0.0.0:9930 \
  --token "master-token" \
  --node-tokens-file /etc/xuanarmor-hub/node-tokens
```

Each line in `node-tokens` uses the format `node_name:token`. Comment lines starting with `#` and empty lines are ignored. After a node token is authenticated, the Hub uses the authenticated node name for policy attribution and rate limiting, preventing `node_name` spoofing through request bodies. The master token remains compatible.

### 9.3 Node Configuration

```toml
[hub]
enabled = true
urls = ["https://hub.example.com:9930"]
node_name = "web-tier-01"
token = "node-token"
sync_pull_interval_s = 10
sync_push_interval_s = 5
sync_rules_enabled = true
```

Nodes retain local policy autonomy when the Hub is unavailable and retry synchronization automatically.

## 10. Observability

### 10.1 Web Console

The console is served at `http://<host>:8720/` by default. It uses a flat design that follows the system light/dark theme, text-only navigation, and no decorative icons.

Pages:

| Page | Content |
|---|---|
| Overview | All KPIs, traffic and drop trends, drop reasons, top attackers and ports, recent attacks. |
| Live Traffic | Sampled packet log, protocol/port filtering, hexadecimal payload view. |
| Attack Events | Event list, source IP detail drawer, block, allowlist, and unblock actions. |
| Protection Modules | Switches and parameters for every protection module, applied immediately. |
| Protection Rules | Blocklist, allowlist, port ACL, L7 fingerprints, protection projects, threat intelligence. |
| Security Operations | Quick block, CIDR allowlist, static blocklist and allowlist management. |
| Audit Log | Operation audit, filters, pagination, SSE stream, CSV export. |
| Cluster | Hub connection status, node list, policy synchronization, per-node tokens. |
| Settings | Runtime information, alert configuration, token management, raw configuration view. |

Console shortcuts:

- `Ctrl/Cmd+K`: command palette for page navigation, search focus, and configuration reload.
- `g` sequences: `g o` overview, `g a` attacks, `g t` traffic, `g l` audit, `g p` modules, `g r` rules, `g s` security, `g c` cluster, `g ,` settings.
- `/`: focus global search.
- Theme follows `prefers-color-scheme`.

### 10.2 Prometheus Metrics

```text
http://<host>:8720/metrics
```

Primary metrics include `xuanarmor_dropped_total`, `xuanarmor_passed_total`, `xuanarmor_blacklist_blocked_total`, `xuanarmor_rate_limited_total`, `xuanarmor_syn_flood_blocked_total`, `xuanarmor_udp_flood_blocked_total`, `xuanarmor_icmp_flood_blocked_total`, `xuanarmor_geoip_blocked_total`, `xuanarmor_conn_track_blocked_total`, `xuanarmor_dropped_by_protocol_total`, `xuanarmor_dropped_by_port_total`, and `xuanarmor_source_dropped_total`.

**New in v0.5.0**: `xuanarmor_map_usage_ratio{name}`, `xuanarmor_map_entries{name}`, `xuanarmor_map_max_entries{name}`, `xuanarmor_fragment_blocked_total{policy}`, and `xuanarmor_port_rate_blocked_total`. The JSON view of map usage is `GET /api/map-usage`; alerting rule examples are in [docs/operations.md](docs/operations.md).

### 10.3 JSON API

```bash
curl -H "Authorization: Bearer <token>" http://<host>:8720/api/stats | jq
```

The full API reference is available in [docs/api.md](docs/api.md).

### 10.4 Audit

- `GET /api/audit`: query audit events with `limit`, `ip`, `action`, `from`, and `to`.
- `GET /api/audit/stream`: SSE stream.
- Audit backends include memory and JSON Lines files with size-based rotation.
- **v0.5.0**: the file backend appends `seq`/`prev_hash`/`hash` (`sha256(seq|prev_hash|canonical content)`)
  to every record and resumes the chain from the file tail after a restart. `GET /api/audit/verify`
  checks chain integrity:

```bash
curl -s -H "Authorization: Bearer <token>" http://<host>:8720/api/audit/verify
# {"ok":true,"checked":1024,"first_bad_seq":null,"path":"/var/log/xuanarmor/audit.log"}
```

### 10.5 TUI

```bash
xuanarmor tui
```

## 11. Performance

### 11.1 Design Goals

- Normal traffic adds only a small number of eBPF map lookups and branches.
- Optional modules are disabled by default and skipped quickly when inactive.
- High-frequency write paths use sampling and batching to reduce map write amplification during attacks.
- Control-plane synchronization tasks are outside the per-packet path.

### 11.2 veth Large-Packet Throughput Benchmark

Environment: Linux kernel 7.0, 8 vCPU, netns + veth, `iperf3 -c <server> -t 5 -P 4` with large-packet TCP.

| Scenario | Throughput | Notes |
|---|---:|---|
| Baseline (no XDP) | 274.44 Gbps | veth memory-copy limit |
| Minimal XDP_PASS (native) | 12.83 Gbps | veth native XDP bottleneck |
| XuanArmor PASS (native, no rules) | 11.85 Gbps | about -7.6% vs minimal program |
| Minimal XDP_PASS (SKB generic) | 124.62 Gbps | SKB generic is faster on veth |
| XuanArmor PASS (SKB generic, no rules) | 112.30 Gbps | about -9.9% vs minimal program |
| XuanArmor PASS (native, modules enabled, no DROP) | 11.81 Gbps | about -0.3% vs empty rules |

Conclusions:

- veth native XDP is the primary bottleneck in this benchmark. XuanArmor adds approximately 7%-10% overhead relative to a minimal XDP_PASS program.
- With large-packet TCP, enabling rate limiting, Trust, connection tracking, and other modules adds less than 1% overhead.
- At 1500-byte packets, native mode processes approximately 1 Mpps and SKB generic mode approximately 9-10 Mpps.
- Small-packet, high-pps, and physical NIC line-rate figures require real NIC testing with `xdp-bench` or `pktgen`; the table above cannot be extrapolated.

### 11.3 High-Frequency Write Optimizations

| Path | Strategy |
|---|---|
| Trust PASS update | 1/64 sampled write with 64x weight compensation. |
| Trust DROP update | 1/16 sampled write for sources whose trust score is already zero. |
| Blacklist hit_count | 1/16 sampled write, adding 16 per sampled update. |
| TOP_ATTACKERS ranking | 1/16 sampled write, adding 16 per sampled update. |
| Blacklist-hit RingBuf events | Suppressed; counts are covered by global statistics and hit_count. |
| Trust disabled (default) | All `TRUST_MAP` reads and writes are skipped — no sampling counter on PASS, no score lookup on DROP. |

Detailed methodology and data are available in [docs/benchmark.md](docs/benchmark.md). Measured v0.5.0 per-packet cost, two-machine attack data, memory footprint, and the capacity formula are in [docs/capacity-planning.md](docs/capacity-planning.md).

### 11.4 Capacity Quick Reference (v0.5.0 measurements)

| Scenario | Measurement |
|---|---|
| Per-packet CPU cost (4 vCPU / generic XDP / netns+veth) | UDP PASS ≈ 92 ns/packet; UDP rate-limit+blocklist DROP and SYN flood DROP ≈ 75 ns/packet |
| 4 vCPU generic, 220k–280k pps | XuanArmor process CPU 2%, ksoftirqd 1.4%–1.8% |
| 2 vCPU real two-machine, 135k pps / 5.4M packets / 99.9% blocklist drops | XuanArmor CPU 5% (peak 7%), system busy 13%, RSS 48MB, control-plane API 0.5ms |
| Normal traffic during attack | p50 unchanged at 3.4ms; p95 8.5ms → 412ms; success rate 96.9% → 75.6% |

Capacity estimate: `cores ≈ peak pps × per-packet cost (75–92ns) / 0.7` (data-plane lower bound;
add control-plane and application overhead). A 2 vCPU host should only carry ≤150k pps of
**recognized** attack traffic; unrecognized traffic requires ≥4 vCPU plus native XDP.

### 11.5 Generic-Mode Combined Attack Measurements (v0.5.4)

Environment: 2 vCPU / 3.6 GB / virtio_net with a **single RX queue** / `rx-gro-hw: on [fixed]`
→ generic; four 2 vCPU attackers on the same internal network, hping3 with multiple vectors.

| Scenario | total_packets | dropped | passed |
|---|---:|---:|---:|
| SYN flood (4 hosts × 10s) | 546,090 | 174,681 | 12,990 |
| UDP flood (4 hosts × 10s) | 849,640 | 838,154 | 11,486 |
| ICMP flood (4 hosts × 10s) | 2,542,342 | 2,533,976 | 8,366 |
| Mixed SYN+UDP+ICMP (4 hosts × 12s) | 954,756 | 786,751 | 10,173 |
| Mixed all-protocol + large packets (4 hosts × 15s) | 1,244,410 | 1,240,257 | 4,153 |
| Legitimate HTTP during attack | — | — | **20/20 succeeded, latency 1.1 → 1.2 ms** |

Cumulative: 20,461,657 packets, 19,108,524 dropped (93.4%); the service stayed available and XDP
stayed attached, and the blocklist only contained the attacking sources (zero false positives).
Full data and discussion are in [docs/benchmark.md](docs/benchmark.md).

> These numbers reflect a **single-queue, 2 vCPU, generic** configuration and are not the project's
> performance ceiling; cite the native benchmarks for performance commitments.


## 12. Testing

### 12.1 Unit Tests

```bash
cargo test --workspace --exclude xuanarmor-ebpf
```

### 12.2 Integration Tests

Integration tests require root privileges and run inside network namespaces. SKB mode is recommended for virtual NICs.

```bash
sudo XUANARMOR_TEST_XDP_MODE=skb bash tests/netns_test.sh
sudo XUANARMOR_XDP_MODE=skb bash tests/hub_node_test.sh
sudo XUANARMOR_XDP_MODE=skb bash tests/full_attack_test.sh
```

Covered scenarios include blocklist, TCP RST response, rate limiting, SYN flood, SYN cookie challenge and recovery, UDP flood, ICMP flood, L7 fingerprints, SIGHUP reload, adaptive thresholds, GeoIP/ASN, threat intelligence, protection project DROP, GeoIP allowlist, IPv4 fragments, connection tracking half-open blocking, and Hub policy synchronization with per-node tokens.

### 12.3 Formatting and Static Analysis

```bash
cargo fmt --all -- --check
cargo clippy --workspace --exclude xuanarmor-ebpf -- -D warnings
cargo +nightly-2026-07-31 clippy --package xuanarmor-ebpf \
  --target bpfel-unknown-none -Z build-std=core -- -D warnings
```

## 13. Project Structure

```text
.
├── xuanarmor/            # Userspace control plane, web console, CLI, TUI
├── xuanarmor-ebpf/       # eBPF/XDP data plane
├── xuanarmor-common/     # Shared structs, constants, and pure functions
├── xuanarmor-hub/        # Distributed policy Hub
├── xtask/              # eBPF build tasks
├── scripts/            # Install, uninstall, benchmark, and release scripts
├── tests/              # Unit and integration test scripts
├── docs/               # Architecture, deployment, operations, API, benchmark, and development docs
├── packaging/          # systemd, example configuration, container, and orchestration files
├── README.md
├── README_EN.md
└── LICENSE
```

## 14. Security Boundaries and Limitations

> The full "symptom / cause / mitigation / current behavior" list is in
> [docs/capability-boundaries.md](docs/capability-boundaries.md).

- **Host-level protection**: designed for L3-L4 protection on a single host or edge node. Tbps-scale bandwidth exhaustion requires upstream scrubbing or carrier mitigation; XuanArmor cannot exceed the physical link capacity.
- **Limited L7 capability**: the L7 module inspects only TCP first-payload fingerprints. It does not perform TCP segment reassembly and does not provide complete application-layer protection against HTTP floods, CC attacks, or slow attacks.
- **Per-IP blocking can hit NAT users**: `block_mode = "hard"` (default) adds over-limit IPs to the blocklist, which can affect a whole NAT/proxy egress. v0.5.0 adds `block_mode = "soft"`: over-limit packets are dropped without blocking, recovering automatically when traffic falls.
- **Spoofed sources and fragments**: per-IP counters are ineffective against spoofed source IPs (v0.4.8 measured: 20k pps with random sources bypassed per-IP blocking entirely). Since v0.5.0 `[port_rate_limit]` is on by default and `[xdp].fragment_policy` (default `rate_limit`) handles non-first IPv4 fragments. `rate_limit` requires `[port_rate_limit].enabled = true`.
- **IPv6 limitation**: the parser does not walk IPv6 extension headers, so the fragment policy only applies to IPv4; SYN cookie is IPv4-only.
- **SYN cookie scope**: IPv4 TCP only, challenge mode, and only sources that exceed the configured threshold. Challenge packets only support 20/24-byte TCP headers; sources that send timestamps/SACK options are dropped while challenged (up to 30s). **This module is experimental and disabled by default**; it is not recommended for high-traffic services with real clients.
- **Protection project scope**: the data plane matches exact IPv4 addresses only. CIDRs are expanded by the control plane with a minimum prefix of `/24`. The project limit is 8192 entries.
- **Rule capacity limits**: `port_acl` supports up to 32 entries and `l7_scan.patterns` supports up to 8 entries due to the kernel 7.0 verifier instruction processing limit.
- **Minimum memory**: `[limits].refuse_memory_mb` (default 256MB) refuses to start and `min_memory_mb` (default 512MB) warns. On a 400MB instance with nginx, sshd became unresponsive; do not permanently bypass with `XUANARMOR_ALLOW_LOW_MEMORY=1`.
- **Virtual NIC limitation**: native XDP_TX on veth and similar virtual NICs can trigger kernel issues. Test environments should use `XUANARMOR_XDP_MODE=skb`.
- **Platform limitation**: Windows is not supported. Kernels without BTF are not supported.
- **Missing physical NIC benchmarks**: current public benchmarks are based on veth. Physical NIC, multi-queue, small-packet pps, and latency figures must be measured in the target environment.
- **Hub is not highly available**: `xuanarmor-hub` is a single-instance stateful service; back it up and expect manual failover.

## 15. Documentation

| Document | Content |
|---|---|
| [docs/user-guide.md](docs/user-guide.md) | Operations and security user guide. |
| [docs/architecture.md](docs/architecture.md) | System architecture, packet journey, and BPF maps. |
| [docs/capability-boundaries.md](docs/capability-boundaries.md) | **Capability boundaries and non-promises** (symptom/cause/mitigation/plan). |
| [docs/capacity-planning.md](docs/capacity-planning.md) | **Capacity planning**: measured CPU/memory, sizing, formulas, map memory, tuning. |
| [docs/deployment.md](docs/deployment.md) | Binary, systemd, container, Kubernetes, and Hub deployment. |
| [docs/operations.md](docs/operations.md) | Daily operations, upgrade/rollback, auth, audit chain, map alerts, troubleshooting. |
| [docs/dev-linux.md](docs/dev-linux.md) | Dependency installation, build, and local testing. |
| [docs/api.md](docs/api.md) | REST API endpoints, requests, and responses. |
| [docs/benchmark.md](docs/benchmark.md) | Benchmark methodology and data. |

## 16. License

Apache-2.0

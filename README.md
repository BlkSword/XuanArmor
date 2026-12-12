# XuanArmor

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="design/xuanarmor-wordmark-dark.svg" />
    <img src="design/xuanarmor-wordmark.svg" alt="XuanArmor · 玄甲" width="560" />
  </picture>
</p>


> 原名 eShield，自 v0.5.2 起项目更名为 **XuanArmor**；可执行文件、systemd 服务名、配置路径（`/etc/xuanarmor`）与 `XUANARMOR_*` 环境变量保持不变，既有部署与升级路径不受影响。

[English](README_EN.md) | 中文

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/BlkSword/XuanArmor)](https://github.com/BlkSword/XuanArmor/releases)
[![Rust](https://img.shields.io/badge/rust-1.8x%20%2B%20nightly--2026--07--31-orange)](https://www.rust-lang.org/)
[![eBPF/XDP](https://img.shields.io/badge/eBPF-XDP-6f42c1)](https://www.iovisor.org/technology/xdp)

XuanArmor 是基于 eBPF/XDP 的主机级 L3-L4 网络防护系统，用于在 Linux 内核网络协议栈之前拦截 SYN Flood、UDP Flood、ICMP Flood、扫描探测与连接耗尽类流量。项目由 Rust 实现，包含 eBPF 数据面、用户态控制面、分布式策略 Hub、Web 控制台、CLI 与 TUI。

## 快速开始（一键部署）

安装完成后会输出**控制台地址**与**控制台密码**（密码只在安装时显示一次，请立即保存；
忘记可用 `sudo xuanarmor reset-token` 重置）。

> 从旧版本（≤ 0.5.1，命令名 `eshield`）升级：直接执行上面的一键命令即可，
> 安装脚本会自动停止旧服务、迁移配置与数据到 `/etc/xuanarmor`、`/var/lib/xuanarmor`，
> 并创建 `/usr/local/bin/eshield` → `xuanarmor` 兼容软链。

一行命令完成下载、SHA256 校验、安装、systemd 注册与启动：

```bash
curl -fsSL https://raw.githubusercontent.com/BlkSword/XuanArmor/main/scripts/install.sh | sudo bash -s -- --version 0.5.8
```

安装脚本会先做环境预检，其中包含 **XDP 模式检测**：读取 `ethtool -i` / `ethtool -k` 与
`numrxqueues`，判断该网卡能否 native。若 `rx-gro-hw` 带 `[fixed]`（云上 virtio_net 常见），
会提前提示"只能 generic，性能约为 native 的 1/3"，避免装完才发现性能不符预期：

```text
[WARN] XDP 模式预检: 只能 generic（SKB 模式，性能约为 native 的 1/3）
[WARN]   宿主机固定开启 GRO_HW/CSUM（on [fixed]），guest 侧无法关闭；驱动 virtio_net；RX 队列 1
[WARN]   如需 native，请换用 rx-gro-hw 不带 [fixed] 的实例/宿主机
```

安装完成后还会从 journald 读取**实际**挂载模式再确认一次；generic 时提示用
`xuanarmor tune` 做 RPS/RFS 调优（见 [8.4 XDP 模式与内核调优](#84-xdp-模式与内核调优)）。

## 两个安装脚本

| 脚本 | 适用场景 |
|---|---|
| `scripts/install.sh` | 直连 GitHub（海外网络/可正常访问 GitHub） |
| `scripts/install-cn.sh` | 国内网络，下载自动走加速站 `https://gh-proxy.org/` |

```bash
# 直连版
curl -fsSL https://raw.githubusercontent.com/BlkSword/XuanArmor/main/scripts/install.sh | sudo bash -s -- --version 0.5.8

# 加速版（国内推荐；脚本本身也经加速站下载）
curl -fsSL https://gh-proxy.org/https://raw.githubusercontent.com/BlkSword/XuanArmor/main/scripts/install-cn.sh | sudo bash -s -- --version 0.5.8
```

加速站前缀可用 `XUANARMOR_GH_PROXY` 覆盖，例如
`sudo XUANARMOR_GH_PROXY=https://gh-proxy.org/ bash install-cn.sh --version 0.5.8`。


## 控制台预览

内置 Web 控制台是**单文件 SPA**（构建产物内嵌进二进制，无需部署任何静态资源），采用设计系统 v4「墨甲」：
深色优先（浅色主题为「霜甲」），用**光的分层**（画布 / 凹陷 / 卡片 / 悬停 / 浮层）代替边框堆叠，
**颜色只表达立场**（刃青 = 可交互 / 放行，红 = 被丢弃，琥珀 = 挑战 / 注意，玉绿 = 健康），
数字一律等宽右对齐。导航按任务分为**指挥 / 调查 / 拦截 / 平台**四组，页面骨架统一为
「标签页 + 工具条 + 批量条 + 表格 + 详情抽屉」。

| 总览 · 盾甲态势（攻击中） | 分析 · 流量与拦截趋势 |
|---|---|
| ![总览](docs/screenshots/console-overview.png) | ![分析](docs/screenshots/console-analytics.png) |

| 攻击事件 | 名单 · 黑名单 / 白名单 / IP 组 |
|---|---|
| ![攻击事件](docs/screenshots/console-attacks.png) | ![名单](docs/screenshots/console-lists.png) |

| 规则 · 端口 ACL / L7 指纹 | 防护项目 |
|---|---|
| ![规则](docs/screenshots/console-rules.png) | ![防护项目](docs/screenshots/console-orchestrate.png) |

| 审计日志（哈希链校验） | 系统设置 · 主题与密度 |
|---|---|
| ![审计日志](docs/screenshots/console-audit.png) | ![设置](docs/screenshots/console-settings.png) |

| 浅色主题「霜甲」 | 登录页 |
|---|---|
| ![浅色主题](docs/screenshots/console-overview-light.png) | ![登录](docs/screenshots/console-login.png) |

控制台特性：

- **总览**：一句话态势 + 入站 / 丢弃 / 拦截率三个大数字 + 流量清洗示意（入站 → 玄甲 → 放行 / 丢弃，
  带宽随实时流量变化）；危险等级 ≥ L1 时顶栏出现威胁线；KPI 条、趋势图、拦截原因构成、TOP 攻击源、
  防护模块、防护有效性、表项水位、最近事件流一屏读完。
- **分析**：唯一回看页，15m / 1h / 6h / 24h / 7d / 30d 窗口（写进 URL 与总览共享），
  拦截原因构成（按窗口增量）、TOP 来源、逐桶明细、CSV 导出。
- **调查**：攻击事件（聚合 / 逐条、时间窗口、批量封禁、IP 画像抽屉）、包日志（ASCII / 十六进制首包）、
  审计日志（操作 / 对象 / 结果、哈希链校验、SSE 推送）。
- **拦截**：名单（黑名单 / 白名单 / IP 组 / 地域与 ASN / 情报源）、规则（端口 ACL / L7 指纹）、
  防护项目（PASS / DROP / DEFEND，模块三态继承）。
- **平台**：节点与 Hub、系统设置（防护默认值、运行参数、访问与令牌、告警通知、外观、实例信息）。
- **交互**：⌘K / Ctrl+K 全局搜索（IPO 对象直达抽屉或封禁）、`g` 前缀跳页、`r` 刷新，
  攻击事件里 `j/k` 移动、`x` 选择、`b` 封禁、`Enter` 详情；列表全部服务端分页。
- **图表**：手写 SVG（无 ECharts），高波动数据按桶聚合 + 自适应平滑 + 包络带，低流量整数抖动不会糊成
  「密集横线」；动效全部手写、零依赖，`prefers-reduced-motion` 下关闭。
- 单文件产物约 **487KB（gzip 185KB，含内嵌 Geist 字体）**，运行时依赖只有 Vue 与 vue-router。

### Hub 控制台

`xuanarmor-hub` 自带独立控制台（`/` 与 `/login`，同样零构建单文件），与节点控制台共用 v4「墨甲」
token：KPI（共享策略 / 接入节点 / 在线节点 / 审计链状态）、节点心跳、共享封禁策略搜索与原因筛选、
解封二次确认、5s 自动刷新、Token 只存 sessionStorage。

![Hub 控制台](docs/screenshots/hub-dashboard.png)

## 文档站

> 可视化文档（与仓库同源，GitHub Pages 源）：入口 `docs/index.html`。
> 仓库开启 **Settings → Pages → Source: GitHub Actions** 后，推送 `docs/` 会自动发布成静态站点
> （含快速开始、用户手册、部署、运维、性能调优、攻击期保护、API、能力边界、FAQ）。

## 目录

- [快速开始（一键部署）](#快速开始一键部署)
- [1. 项目概述](#1-项目概述)
- [2. 能力范围](#2-能力范围)
- [3. 系统架构](#3-系统架构)
- [4. 环境要求](#4-环境要求)
- [5. 构建与安装](#5-构建与安装)
- [6. 快速开始](#6-快速开始)
- [7. 配置参考](#7-配置参考)
- [8. 运行时操作](#8-运行时操作)
- [9. 分布式 Hub](#9-分布式-hub)
- [10. 可观测性](#10-可观测性)
- [11. 性能特征](#11-性能特征)
- [12. 测试](#12-测试)
- [13. 项目结构](#13-项目结构)
- [14. 安全边界与限制](#14-安全边界与限制)
- [15. 文档索引](#15-文档索引)
- [16. 许可证](#16-许可证)

## 1. 项目概述

> **v0.5.8（2026-12-06）**：控制台设计系统 v4「墨甲」（深色优先 / 浅色「霜甲」、五层表面、密度可调）、
> 盾甲态势首屏、Hub 自带控制台同步改造、高波动折线图重做（抽稀 + 自适应平滑 + 包络带）、
> 顶栏常驻搜索框收敛到 ⌘K，以及登录页 401 噪音与态势标题误判等一批修复。
>
> **v0.5.4（2026-11-15）**：控制台大数据量治理（服务端分页、gzip、降采样、表项水位告警）、
> 新增 `xuanarmor tune` 内核收包调优、安装脚本主动检测 XDP 模式、控制台 Token 缩短为 12 位。
>
> **v0.5.3（2026-11-08）**：邮件告警、Token 管理、版本检测、模块默认值与数据面热路径优化、控制台滚动与深色模式组合标。
>
> **v0.5.2（2026-10-31）**：平滑升级。XDP 程序以 BPF link 挂载并 pin 到 bpffs，进程退出后旧程序继续过滤，
> 新进程启动时原子替换，升级/重启期间数据面不中断；新增 `xuanarmor upgrade`（备份、健康检查、失败回滚）与
> `xuanarmor detach`；Web 监听支持 `SO_REUSEPORT` 并优雅关闭。
> **v0.5.0（2026-10-31）**：产品化与能力补齐。修复伪造源 IP 与 IPv4 分片绕过（默认开启按目的端口聚合
> 限速、新增 `[xdp].fragment_policy` 分片策略）、新增 `[rate_limit].block_mode = hard|soft` 软封禁、
> 启动内存预检、只读 Token（RBAC-lite）、审计哈希链防篡改、map 水位可观测。
> 完整变更见 [CHANGELOG.md](CHANGELOG.md)，能力边界见 [docs/capability-boundaries.md](docs/capability-boundaries.md)。

XuanArmor 将过滤逻辑部署在网卡驱动层的 XDP 钩子上。数据包在进入内核协议栈之前完成解析、规则匹配与丢弃决策，避免恶意流量消耗协议栈、连接表和应用进程资源。

系统定位为**主机级第一道防线**，适用于单机、边缘节点、源站、游戏服务器与内部服务等场景。系统不替代云清洗、CDN 或运营商级 DDoS 清洗设备，无法突破物理链路带宽上限。

主要组成部分：

| 组件 | 说明 |
|---|---|
| `xuanarmor-ebpf` | XDP/eBPF 数据面，负责每包解析、规则匹配、丢弃、TCP RST 与 SYN Cookie 回包。 |
| `xuanarmor` | 用户态控制面，负责配置、API、Web 控制台、TUI、持久化、审计、告警与 Hub 同步。 |
| `xuanarmor-common` | 数据面与控制面共享的结构体、常量与纯函数。 |
| `xuanarmor-hub` | 分布式策略聚合服务，负责多节点策略共享、节点注册与每节点 Token 管理。 |
| `xtask` | 构建任务封装，固定 eBPF 工具链与目标平台。 |

## 2. 能力范围

### 2.1 数据面能力

| 能力 | 说明 |
|---|---|
| eBPF/XDP 早期过滤 | 在网卡驱动层完成丢弃决策，不经过内核协议栈。 |
| CIDR 白名单 | 基于 LPM Trie，支持 IPv4/IPv6，白名单命中后尽早放行。 |
| 动态黑名单 | 基于 LRU Hash，支持永久与限时封禁，到期自动解封。 |
| Per-IP 速率限制 | 指数衰减滑动窗口，用于识别突发连接与请求；`block_mode = hard/soft` 控制超限后是否拉黑。 |
| 按目的端口聚合限速 | 按「协议 + 目的端口」维度限速，**v0.5.0 起默认开启**，用于抵御伪造源 IP 绕过 per-IP 计数。 |
| 分片策略 | IPv4 非首片分片：`pass` / `rate_limit`（默认）/ `drop`，堵住"跳过 L4 模块"的绕过面。 |
| UDP/ICMP Flood 防护 | 对无连接流量执行 per-IP 与按端口速率抑制（支持 soft 模式不拉黑）。 |
| 端口/协议 ACL | 支持 `tcp`、`udp`、`icmp`、`icmpv6`、`any`，支持端口、端口范围与通配。 |
| SYN Cookie 代理 | IPv4 TCP SYN Flood 场景下返回 SYN-ACK Cookie，验证合法 ACK 后放行。 |
| TCP RST 回包 | 对被丢弃的 TCP 连接回复 RST，减少客户端重传堆积。 |
| GeoIP/ASN 过滤 | 基于 CSV CIDR 列表按国家或 ASN 放行/封禁，支持 `default_action`。 |
| 威胁情报联动 | 定时同步外部 feed，批量写入黑名单或白名单。 |
| L7 指纹扫描 | 检查 TCP 首包特征，用于识别扫描与探测行为。 |
| 连接跟踪/CC 防御 | 可选模块，对单源半连接计数，仅 SYN/ACK/RST 访问 map，超阈值丢弃。 |
| 防护项目 | 按目标 IPv4、端口、协议组合策略，支持 PASS、DROP 与 DEFEND。 |
| 自适应阈值 | 按时间窗口聚合事件，对重复触发规则的源提升封禁时长。 |
| Trust Score | IP 双向信誉评分，PASS 加分、DROP 减分，动态调制速率阈值。 |
| Danger Signal | 根据系统负载与攻击强度调整全局危险等级与阈值。 |
| 数据包采样日志 | 按采样率上报 DROP 包，用于溯源与取证。 |

### 2.2 控制面与运维能力

| 能力 | 说明 |
|---|---|
| Web 控制台 | Vue 3 + TypeScript 单文件 SPA（`console/`），跟随系统亮/暗色，文本导航、命令面板与高密度表格。 |
| CLI 与 TUI | `xuanarmor start/status/block/unblock/reload/check/tui/reset-token/upgrade/detach/tune`。 |
| 配置热加载 | 通过 `SIGHUP` 或 `systemctl reload` 重新加载配置。 |
| 认证与 RBAC-lite | 可选 Bearer Token；v0.5.0 新增只读 Token（只允许 GET/HEAD），本机回环请求跳过 Token 校验。 |
| 上游编排 API | `POST /api/policy/apply` 原子下发策略（dry-run、差异返回、`Idempotency-Key` 幂等）、`GET /api/events` 游标与 SSE 推送、`GET /api/version` 能力探测、`GET /api/openapi.json`；详见 [docs/api.md](docs/api.md#上游编排-apiv052)。 |
| 多 Token | `[[api_tokens]]` 支持 admin/operator/readonly 角色与作用域，运行时创建/吊销；审计可定位调用方。 |
| 持久化 | 动态规则与时序指标写入 redb，进程重启后恢复。 |
| 审计 | 内存或 JSON Lines 审计后端（带 `seq`/`prev_hash`/`hash` 哈希链），支持 SSE 实时流、CSV 导出与 `GET /api/audit/verify` 防篡改校验。 |
| 指标 | Prometheus `/metrics`、JSON `/api/stats`、map 水位 `/api/map-usage`。 |
| 平滑升级 | 进程退出时保留 XDP 挂载，升级/重启期间数据面不中断；`xuanarmor upgrade` 自动备份、健康检查与失败回滚。 |
| 安装与生命周期 | `scripts/install.sh` 支持 `--version`、`--sha256`、`--rollback`、`--uninstall`，升级前自动备份。 |
| 告警 | 支持 Webhook 告警与阈值、冷却时间配置。 |
| 分布式策略 | Hub 聚合多节点策略；支持 master token 与每节点 Token。 |
| 内核兼容 | 固定 `nightly-2026-07-31` 与 `bpf-linker 0.10.4`；支持 `XUANARMOR_XDP_MODE=skb` 规避虚拟网卡原生 XDP 问题。 |
| XDP 模式预检 | 安装脚本按 `ethtool -k` 判断网卡能否 native；`rx-gro-hw` 带 `[fixed]` 时提示只能 generic 并给出性能预期（v0.5.4）。 |
| 内核收包调优 | `xuanarmor tune` 按挂载模式自动调优：generic 用 RPS/RFS、native 用中断亲和性，均含 NAPI 预算；支持 `--dry-run`/`--revert`/`--json`（v0.5.4）。 |

## 3. 系统架构

```text
┌──────────────────────────────────────────────────────────────┐
│ 管理面                                                       │
│ Web 控制台（axum） │ CLI（clap） │ TUI（ratatui）            │
└──────────────────────────────┬───────────────────────────────┘
                               │ REST API / SSE / 配置监听
┌──────────────────────────────▼───────────────────────────────┐
│ 控制面（Rust 用户态）                                         │
│ 配置管理 │ 事件消费 │ 自适应引擎 │ 持久化 │ 指标 │ 审计 │ Hub │
└──────────────────────────────┬───────────────────────────────┘
                               │ BPF Maps / Ring Buffer
┌──────────────────────────────▼───────────────────────────────┐
│ 数据面（eBPF/XDP）                                           │
│ 包解析 → 白名单 → 端口 ACL → 黑名单 → 防护项目 → GeoIP      │
│ → 连接跟踪 → TCP（SYN Cookie/SYN Flood）→ UDP/ICMP Flood     │
│ → L7 指纹 → 速率限制 → Trust/统计 → 决策                    │
└──────────────────────────────────────────────────────────────┘
```

数据包旅程、BPF Map 布局与状态机细节见 [docs/architecture.md](docs/architecture.md)。

## 4. 环境要求

### 4.1 运行环境

- Linux 内核 5.10 或更高版本，并启用 BTF：

  ```bash
  ls /sys/kernel/btf/vmlinux
  ```

- root 权限或以下 capabilities：`CAP_BPF`、`CAP_NET_ADMIN`、`CAP_NET_RAW`、`CAP_PERFMON`、`CAP_IPC_LOCK`。
- 支持 XDP 的网卡；虚拟网卡环境建议使用 SKB 通用模式。
- 内存：建议 ≥ 1GB，最低 512MB（`[limits]` 默认在 256MB 以下拒绝启动，见
  [docs/capacity-planning.md](docs/capacity-planning.md)）。

### 4.2 构建环境

- stable Rust 工具链（构建用户态与 Hub）。
- nightly 工具链固定为 `nightly-2026-07-31`，用于 eBPF 构建，需要 `rust-src` 与 `clippy` 组件。
- `bpf-linker 0.10.4`。
- clang/LLVM、libelf、musl 工具链。
- `x86_64-unknown-linux-musl` Rust target。

构建工具链可通过以下环境变量覆盖：

| 变量 | 作用 |
|---|---|
| `XUANARMOR_EBPF_TOOLCHAIN` | 覆盖 eBPF 构建使用的 nightly 工具链。 |
| `XUANARMOR_XDP_MODE` | 设为 `skb` 或 `generic` 时强制 SKB 通用模式挂载。 |
| `XUANARMOR_INTERFACE` | 覆盖配置中的监听网卡。 |
| `XUANARMOR_ALLOW_LOW_MEMORY` | 设为 `1` 时跳过 `[limits].refuse_memory_mb` 的启动内存预检（不推荐）。 |
| `XUANARMOR_ASSUME_TLS_PROXY` | 设为 `1` 表示控制台已由 TLS 反代终结，关闭明文 HTTP 告警。 |

Windows 主机无法直接构建或运行本项目。构建与测试应在 WSL2、Linux 虚拟机或 Linux 云主机中进行。

## 5. 构建与安装

### 5.1 一键安装

```bash
sudo bash scripts/install.sh --build
```

安装脚本执行以下操作：

1. 使用固定 nightly 工具链构建 eBPF 程序。
2. 使用 musl target 静态构建用户态二进制。
3. 安装 `xuanarmor` 到 `/usr/local/bin`。
4. 创建默认配置 `/etc/xuanarmor/config.toml`（升级时不会覆盖已有配置）。
5. 安装并启用 systemd 服务。

升级、回滚与卸载（v0.5.2）：

```bash
# 已安装 v0.5.2+ 时，install.sh 会调用 xuanarmor upgrade：
#   旧进程退出期间 XDP 保持挂载，新进程启动时原子替换程序；健康检查失败自动回滚。
# 也可直接使用 CLI（同一流程）：
sudo xuanarmor upgrade --binary /path/to/new/xuanarmor --config /etc/xuanarmor/config.toml

# 升级到指定版本；升级前自动备份到 /var/lib/xuanarmor/backup/<时间戳>/
sudo bash scripts/install.sh --version 0.5.8
sudo bash scripts/install.sh --version 0.5.8 --sha256 <官方 SHA256>

# 回滚到最近一次备份（或指定备份目录）
sudo bash scripts/install.sh --rollback
sudo bash scripts/install.sh --rollback /var/lib/xuanarmor/backup/20261030-090000

# 卸载（默认保留 /etc/xuanarmor 与数据；--purge 一并删除）
sudo bash scripts/install.sh --uninstall
sudo bash scripts/install.sh --uninstall --purge
```

完整流程与注意事项见 [docs/operations.md](docs/operations.md)。

### 5.2 手动构建

```bash
export XUANARMOR_EBPF_TOOLCHAIN=nightly-2026-07-31

cargo xtask build-ebpf
cargo build --package xuanarmor --target x86_64-unknown-linux-musl --release
cargo build --package xuanarmor-hub --release
```

构建产物：

```text
target/x86_64-unknown-linux-musl/release/xuanarmor
target/release/xuanarmor-hub
target/bpfel-unknown-none/release/xuanarmor
```

eBPF 目标文件由 `include_bytes_aligned!` 嵌入用户态二进制，部署时仅需分发用户态可执行文件。

## 6. 快速开始

### 6.1 最小配置

```toml
interface = "eth0"
web_bind = "0.0.0.0:8720"
api_token = "replace-with-a-random-token"
# readonly_token = "replace-with-another-random-token"   # 只读 Token（可选，v0.5.0）

whitelist = ["10.0.0.0/8"]
blacklist = []

[xdp]
mode = "auto"
fragment_policy = "rate_limit"   # v0.5.0 默认：非首片分片按协议聚合限速

[rate_limit]
enabled = true
threshold = 2000                 # 突发信用，稳态约 2500pps/单 IP
tick_ms = 100
decay_num = 7
decay_den = 8
block_duration_s = 120
block_mode = "hard"              # hard=写黑名单（默认）；soft=只丢弃不拉黑（NAT 出口推荐）

[port_rate_limit]
enabled = true                   # v0.5.0 起默认开启，防伪造源绕过
threshold = 2000
tick_ms = 100

[limits]
min_memory_mb = 512
refuse_memory_mb = 256

[syn_proxy]
enabled = true                   # 默认开启

[conn_track]
enabled = false
threshold = 20
window_ms = 10000
```

完整配置示例见 [packaging/config.example.toml](packaging/config.example.toml)。

### 6.2 启动

```bash
sudo xuanarmor start --config /etc/xuanarmor/config.toml
```

控制台默认监听 `http://<host>:8720/`。未设置 `api_token` 时，系统生成随机 Token 并在日志中输出前缀；可通过 `xuanarmor reset-token` 重置。

### 6.3 systemd 管理

```bash
sudo systemctl start xuanarmor
sudo systemctl status xuanarmor
sudo systemctl stop xuanarmor
sudo systemctl reload xuanarmor
sudo journalctl -u xuanarmor -f
```

`reload` 触发 `SIGHUP`，重新加载配置文件，不中断 XDP 挂载。

### 6.4 虚拟网卡测试模式

在 veth、bridge 等虚拟网卡上，原生 XDP_TX 可能触发内核异常。测试环境建议：

```bash
XUANARMOR_XDP_MODE=skb sudo xuanarmor start --config /etc/xuanarmor/config.toml
```

集成测试脚本通过 `XUANARMOR_TEST_XDP_MODE=skb` 统一使用 SKB 模式。

## 7. 配置参考

默认配置路径为 `/etc/xuanarmor/config.toml`。

| 配置段 / 字段 | 作用 |
|---|---|
| `interface` | XDP 挂载网卡。 |
| `web_bind` | Web/API 监听地址，默认 `0.0.0.0:8720`。 |
| `api_token` | 读写 Bearer Token；未设置时生成随机 Token。 |
| `readonly_token` | **v0.5.0**：只读 Token，仅允许 GET/HEAD/OPTIONS，写操作 403。 |
| `whitelist` / `blacklist` | 启动时加载的静态 CIDR 白名单与永久黑名单。 |
| `[xdp]` | XDP 挂载策略（`mode`、`disable_offloads`、`auto_reattach`）、分片策略 `fragment_policy`（v0.5.0）与平滑升级相关 `persist_link`/`pin_path`（v0.5.2）。 |
| `[limits]` | **v0.5.0**：启动内存预检（`min_memory_mb` 告警、`refuse_memory_mb` 拒绝启动）。 |
| `[rate_limit]` | per-IP 指数衰减速率限制、触发封禁时长与 `block_mode`（hard/soft，v0.5.0）。 |
| `[port_rate_limit]` | 按协议与目的端口的固定窗口限速，**v0.5.0 起默认开启**。 |
| `[syn_proxy]` | IPv4 SYN Cookie 代理开关（默认开启，仅对超阈值源挑战）。 |
| `udp_flood_enabled` / `icmp_flood_enabled` | 无连接 Flood 防护顶层开关。 |
| `[l7_scan]` | TCP 首包指纹匹配（不是 WAF）。 |
| `[adaptive]` | 重复触发规则的自动封禁窗口与阈值。 |
| `[geoip]` | 基于国家/地区或 ASN 的 CSV CIDR 放行/封禁。 |
| `[threat_intel]` | 外部威胁情报 feed 同步。 |
| `[trust_score]` | IP 双向信誉评分与除数配置。 |
| `[danger_signal]` | 系统危险等级监测与阈值调整。 |
| `[conn_track]` | 可选连接跟踪/半连接 CC 防御。 |
| `[port_acl]` | 端口/协议 allow/drop 规则。 |
| `[protection_projects]` | 按目标 IPv4、端口、协议组合的防护项目。 |
| `[packet_log]` | DROP 包采样日志。 |
| `[hub]` | 分布式 Hub 同步配置。 |
| `timeseries_retention_days` | 时序指标保留天数。 |
| `[audit]` | 审计后端与文件轮转；**v0.5.0** 文件后端带哈希链，可用 `/api/audit/verify` 校验。 |
| `alert_webhook_url` / `alert_webhook_type` / `alert_threshold_dps` / `alert_cooldown_s` | Webhook 告警地址、类型、阈值与冷却时间（顶层配置项）。 |

配置约束：

- `protection_projects.target_ips` 不能为空，且至少包含一个 IPv4 目标；数据面仅支持 IPv4 精确匹配，CIDR 由控制面展开，下限为 `/24`，项目策略上限 8192 条。
- `port_acl` 最多 32 条，`l7_scan.patterns` 最多 8 条。该上限用于满足内核 7.0 verifier 的 100 万指令处理限制。
- `conn_track.threshold` 与 `conn_track.window_ms` 必须大于 0。

## 8. 运行时操作

### 8.1 CLI 命令

```bash
# 启动守护进程
sudo xuanarmor start --config /etc/xuanarmor/config.toml

# 查看本机状态
xuanarmor status

# 封禁 IP；duration 为 0 表示永久
xuanarmor block 192.0.2.1 --duration 300

# 解封 IP
xuanarmor unblock 192.0.2.1

# 重新加载配置
xuanarmor reload

# 校验配置
xuanarmor check --config /etc/xuanarmor/config.toml

# 启动 TUI
xuanarmor tui

# 远程 API
xuanarmor status --endpoint http://xuanarmor-host:8720
xuanarmor block 192.0.2.1 --endpoint http://xuanarmor-host:8720

# 重置控制台 Token（16 位十六进制，仅 admin；会写回 config.toml）
xuanarmor reset-token

# 内核收包调优：先看计划，再执行，可还原
sudo xuanarmor tune --dry-run
sudo xuanarmor tune
sudo xuanarmor tune --revert
```

### 8.2 认证与角色

- 设置 `api_token` 后，Dashboard、`/api/*` 与 `/metrics` 需要 `Authorization: Bearer <token>`。
- 本机 CLI 通过回环地址访问时自动跳过 Token 校验。
- 设置 `readonly_token`（v0.5.0）后，持有该 Token 的请求只允许 `GET`/`HEAD`/`OPTIONS`，
  写操作返回 403；`GET /api/auth/check` 返回 `{"role":"admin"|"readonly"}`。
  只读 Token 适合监控抓取与只读大屏，不能用于控制台登录。
- Web 控制台支持通过 `/login` 页面设置 Cookie，用于浏览器访问。
- 控制台 Token 为 **16 位十六进制**（v0.5.8 起；v0.5.4~0.5.7 为 12 位），兼顾可抄录与爆破余量；
  `xuanarmor reset-token` 生成的新 Token 会自动写回配置文件，重启后保持。
- 修改 `api_token` / `readonly_token` 后需重启服务生效。

### 8.3 热加载

```bash
sudo systemctl reload xuanarmor
sudo kill -HUP $(pidof xuanarmor)
```

### 8.4 XDP 模式与内核调优

XuanArmor 支持两种 XDP 挂载方式，**性能相差约 3 倍**：

| 模式 | 执行位置 | 相对性能 |
|---|---|---|
| `native`（驱动层） | 网卡驱动 NAPI 上下文，`sk_buff` 分配之前 | 基准 |
| `generic`（SKB 模式） | `sk_buff` 分配之后，走内核通用 XDP 路径 | 约 native 的 1/3 |

安装脚本会在安装前自动预检并提示；也可以手动判断：

```bash
ethtool -k eth0 | grep -E 'rx-gro-hw|rx-checksumming'
```

- 输出 `rx-gro-hw: on [fixed]` → **只能 generic**。宿主机固定实现 GRO_HW/CSUM 后，
  guest 内无法关闭（`ethtool -K eth0 rx-gro-hw off` 会被拒绝），换实例规格才能解决。
- 输出 `rx-gro-hw: off` 或不带 `[fixed]` → 可使用 native。

通用模式可用 `xuanarmor tune` 提升吞吐。它会按当前挂载模式自动选择策略，
并把修改前的原值写入 `<store_path 目录>/tune-state.json`，`--revert` 可完整还原：

```bash
# 只看调优计划，不修改任何参数
sudo xuanarmor tune --dry-run

# 执行调优（自动识别 generic / native）
sudo xuanarmor tune

# JSON 输出，便于编排与巡检
sudo xuanarmor tune --json

# 还原全部修改（sysctl / RPS / RFS / 中断亲和性）
sudo xuanarmor tune --revert
```

| 模式 | 调优项 |
|---|---|
| generic | RPS（`rps_cpus` 覆盖全部在线 CPU）、RFS（`rps_flow_cnt`、`net.core.rps_sock_flow_entries`）、NAPI 预算（`netdev_budget` / `netdev_budget_usecs` / `netdev_max_backlog`） |
| native | 每个 RX 队列的 IRQ 亲和性（`/proc/irq/N/smp_affinity_list`）、NAPI 预算 |

实测（2 vCPU / 单 RX 队列 / generic，4 机并发 UDP Flood）：调优后 dropped pps 从
**76,442 提升到 87,462（+14.4%）**。队列数与 CPU 核数越多，RPS 的收益越大。

> `tune` 只调整内核收包参数，不改变挂载模式；native / generic 由 `[xdp].mode`
> 与驱动能力共同决定。详细的调优前后方法与数据见
> [docs/benchmark.md](docs/benchmark.md)。

## 9. 分布式 Hub

`xuanarmor-hub` 用于多节点策略聚合与共享。

### 9.1 启动 Hub

```bash
xuanarmor-hub --bind 0.0.0.0:9930 --token "master-token"
```

生产环境应在 Hub 前部署 TLS 终止层，例如 nginx 或 Caddy。

### 9.2 每节点 Token

```bash
xuanarmor-hub --bind 0.0.0.0:9930 \
  --token "master-token" \
  --node-tokens-file /etc/xuanarmor-hub/node-tokens
```

`node-tokens` 文件每行格式为 `node_name:token`，支持 `#` 注释与空行。节点专属 Token 认证成功后，Hub 使用认证节点名记录策略与限流，避免请求体伪造 `node_name`。master token 保持兼容。

### 9.3 节点配置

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

节点在 Hub 不可用时保持本地策略自治，并自动重试同步。

## 10. 可观测性

### 10.1 Web 控制台

控制台默认地址为 `http://<host>:8720/`，前端为 `console/` 下的 Vue 3 + TypeScript 单文件 SPA，
由 `include_str!("../web/app.html")` 嵌入二进制；跟随系统亮/暗色，导航与操作以文本为主。

页面组成：

| 页面 | 内容 |
|---|---|
| 总览 | KPI 卡片、流量与拦截趋势、拦截原因分布、TOP 攻击源、防护模块状态与最近事件。 |
| 攻击事件 | 事件列表、协议/动作筛选、批量封禁、IP 详情抽屉。 |
| 包日志 | RingBuf 采样包、TCP 标志与载荷预览、数据包详情抽屉。 |
| 审计日志 | 控制面写操作、来源筛选、SSE 实时流。 |
| 防护模块 | 全部模块的开关与阈值，改动运行时生效。 |
| 访问控制 | 黑名单、白名单、端口 ACL 的增删改查。 |
| L7 指纹 | 特征串 / 掩码编辑与本地匹配预演。 |
| 防护项目 | 目标 + 端口 + 模块位图编排，PASS / DROP / DEFEND。 |
| GeoIP 与情报 | 国家 / ASN 策略与威胁情报源。 |
| 规则与 Hub | 节点列表、规则包结构与同步状态。 |
| 系统设置 | 运行参数、告警、Token 管理与危险信号。 |

控制台支持：

- `Ctrl/Cmd+K`：命令面板，支持页面跳转、刷新、切换主题、快捷封禁/加白。
- `/`：打开搜索/命令面板；`R`：手动刷新统计。
- 主题跟随操作系统 `prefers-color-scheme`，并可在顶栏手动切换。

前端工程、构建方式与示例截图见 [`console/README.md`](console/README.md)。

### 10.2 Prometheus 指标

```text
http://<host>:8720/metrics
```

主要指标包括：

- `xuanarmor_dropped_total`
- `xuanarmor_passed_total`
- `xuanarmor_blacklist_blocked_total`
- `xuanarmor_rate_limited_total`
- `xuanarmor_syn_flood_blocked_total`
- `xuanarmor_udp_flood_blocked_total`
- `xuanarmor_icmp_flood_blocked_total`
- `xuanarmor_geoip_blocked_total`
- `xuanarmor_conn_track_blocked_total`
- `xuanarmor_dropped_by_protocol_total`
- `xuanarmor_dropped_by_port_total`
- `xuanarmor_source_dropped_total`
- **v0.5.0 新增**：`xuanarmor_map_usage_ratio{name}`、`xuanarmor_map_entries{name}`、
  `xuanarmor_map_max_entries{name}`、`xuanarmor_fragment_blocked_total{policy}`、
  `xuanarmor_port_rate_blocked_total`

map 水位的 JSON 视图为 `GET /api/map-usage`；告警规则示例见
[docs/operations.md](docs/operations.md)。

### 10.3 JSON API

```bash
curl -H "Authorization: Bearer <token>" http://<host>:8720/api/stats | jq
```

完整 API 说明见 [docs/api.md](docs/api.md)。

### 10.4 审计

- `GET /api/audit`：查询审计事件，支持 `limit`、`ip`、`action`、`from`、`to`。
- `GET /api/audit/stream`：SSE 实时推送。
- 审计后端支持内存与 JSON Lines 文件；文件后端支持大小轮转。
- **v0.5.0**：文件后端每条记录追加 `seq`/`prev_hash`/`hash`（`sha256(seq|prev_hash|规范化内容)`），
  进程重启自动从文件尾部恢复链；`GET /api/audit/verify` 校验完整性：

```bash
curl -s -H "Authorization: Bearer <token>" http://<host>:8720/api/audit/verify
# {"ok":true,"checked":1024,"first_bad_seq":null,"path":"/var/log/xuanarmor/audit.log"}
```

### 10.5 TUI

```bash
xuanarmor tui
```

## 11. 性能特征

### 11.1 设计目标

- 正常流量仅增加少量 eBPF map 查询与分支判断。
- 可选模块默认关闭；未启用模块在数据面快速跳过。
- 攻击期高频写路径采用采样与批量策略，降低 map 写放大。
- 控制面同步任务不位于每包路径。

### 11.2 veth 大包吞吐基准

测试环境：Linux 内核 7.0，8 vCPU，netns + veth，`iperf3 -c <server> -t 5 -P 4` 大包 TCP。

| 场景 | 吞吐 | 说明 |
|---|---:|---|
| Baseline（无 XDP） | 274.44 Gbps | veth 本机内存拷贝上限 |
| 最小 XDP_PASS 程序（原生模式） | 12.83 Gbps | veth 原生 XDP 自身瓶颈 |
| XuanArmor PASS（原生模式，空规则） | 11.85 Gbps | 相对最小程序约 -7.6% |
| 最小 XDP_PASS 程序（SKB 通用模式） | 124.62 Gbps | 通用模式在 veth 上更快 |
| XuanArmor PASS（SKB 通用模式，空规则） | 112.30 Gbps | 相对最小程序约 -9.9% |
| XuanArmor PASS（原生模式，模块启用但不触发 DROP） | 11.81 Gbps | 相对空规则约 -0.3% |

基准结论：

- veth 原生 XDP 是主要瓶颈，XuanArmor 程序相对最小 XDP_PASS 程序增加约 7%–10% 开销。
- 大包 TCP 场景下，启用速率限制、Trust、连接跟踪等模块后额外开销低于 1%。
- 大包 1500B 下，原生模式约 1 Mpps，SKB 通用模式约 9–10 Mpps。
- 小包、高 pps 与物理网卡线速必须通过真实网卡、`xdp-bench` 或 `pktgen` 复测，不能由本表推算。

### 11.3 高频写路径优化

| 路径 | 策略 |
|---|---|
| Trust PASS 更新 | 1/64 采样写入，按 64 倍权重补偿。 |
| Trust DROP 更新 | 信任分已归零的源 1/16 采样写入。 |
| Blacklist hit_count | 1/16 采样写入，单次补 16。 |
| TOP_ATTACKERS 热榜 | 1/16 采样写入，单次补 16。 |
| 黑名单命中 RingBuf 事件 | 不再写入，计数由全局统计与 hit_count 覆盖。 |
| Trust 关闭时（默认） | 完全跳过 `TRUST_MAP` 读写——PASS 不再递增采样计数，DROP 不再读信誉分。 |

详细基准方法与 veth 大包数据见 [docs/benchmark.md](docs/benchmark.md)；
v0.5.0 的实测单包成本、真实两机攻击数据、内存占用与容量公式见
[docs/capacity-planning.md](docs/capacity-planning.md)。

### 11.4 容量速查（v0.5.0 实测）

| 场景 | 实测 |
|---|---|
| 单包 CPU 成本（4 vCPU / generic XDP / netns+veth） | UDP PASS ≈ 92 ns/包；UDP 限速+黑名单 DROP / SYN Flood DROP ≈ 75 ns/包 |
| 4 vCPU generic，22 万~28 万 pps | XuanArmor 进程 CPU 2%，ksoftirqd 1.4~1.8% |
| 2 vCPU 真实两机，135k pps / 540 万包 / 99.9% 黑名单丢弃 | XuanArmor CPU 5%（峰值 7%）、系统繁忙 13%、RSS 48MB、API 0.5ms |
| 攻击期正常流量 | p50 3.4ms 不变；p95 8.5ms → 412ms；成功率 96.9% → 75.6% |

容量估算：`所需核数 ≈ 峰值 pps × 单包成本(75~92ns) / 0.7`（数据面理论下限，另加控制面与业务开销）；
2 vCPU 建议只承载 ≤150k pps 的已识别攻击，未识别流量建议 ≥4 vCPU + native XDP。

### 11.5 generic 组合攻击实测（v0.5.4）

测试环境：2 vCPU / 3.6 GB / virtio_net **单 RX 队列** / `rx-gro-hw: on [fixed]` → generic；
4 台 2 vCPU 攻击机内网直连，hping3 多向量并发。

| 场景 | total_packets | dropped | passed |
|---|---:|---:|---:|
| SYN Flood（4 机 × 10s） | 546,090 | 174,681 | 12,990 |
| UDP Flood（4 机 × 10s） | 849,640 | 838,154 | 11,486 |
| ICMP Flood（4 机 × 10s） | 2,542,342 | 2,533,976 | 8,366 |
| 混合 SYN+UDP+ICMP（4 机 × 12s） | 954,756 | 786,751 | 10,173 |
| 全协议混合 + 大包（4 机 × 15s） | 1,244,410 | 1,240,257 | 4,153 |
| 攻击期间正常 HTTP 请求 | — | — | **20/20 成功，延迟 1.1→1.2 ms** |

累计 20,461,657 包、丢弃 19,108,524（93.4%）；攻击期间服务一直可用，XDP 未掉挂，
黑名单只命中攻击源（无误杀）。完整数据与评价见 [docs/benchmark.md](docs/benchmark.md)。

> 本节数据反映的是**单队列 + 2 vCPU + generic** 这一受限配置，不代表项目性能上限；
> 性能承诺请引用 native 基准。


## 12. 测试

### 12.1 单元测试

```bash
cargo test --workspace --exclude xuanarmor-ebpf
```

### 12.2 集成测试

集成测试需要 root 权限，并在 network namespace 中运行。虚拟网卡环境建议使用 SKB 模式。

```bash
sudo XUANARMOR_TEST_XDP_MODE=skb bash tests/netns_test.sh
sudo XUANARMOR_XDP_MODE=skb bash tests/hub_node_test.sh
sudo XUANARMOR_XDP_MODE=skb bash tests/full_attack_test.sh

# SYN Proxy 兜底：带 TCP 选项的 SYN Flood 必须被丢弃（不直通内核）
sudo SKIP_BUILD=1 bash tests/syn_proxy_options_test.sh
```

覆盖场景：

- 黑名单、TCP RST 回包、速率限制
- SYN Flood、SYN Cookie 挑战与合法连接恢复
- UDP Flood、ICMP Flood、L7 指纹
- SIGHUP 热加载与服务停止恢复
- 自适应阈值、GeoIP/ASN、威胁情报
- 防护项目 DROP、GeoIP allowlist、IPv4 分片
- 连接跟踪半连接拦截
- SYN Proxy 对带 TCP 选项（timestamps/SACK）SYN 的兜底丢弃
- Hub 策略同步、解封、规则下发与每节点 Token

### 12.3 构建与静态检查

```bash
cargo fmt --all -- --check
cargo clippy --workspace --exclude xuanarmor-ebpf -- -D warnings
cargo +nightly-2026-07-31 clippy --package xuanarmor-ebpf \
  --target bpfel-unknown-none -Z build-std=core -- -D warnings
```

## 13. 项目结构

```text
.
├── xuanarmor/            # 用户态控制面、Web 控制台、CLI、TUI
├── xuanarmor-ebpf/       # eBPF/XDP 数据面
├── xuanarmor-common/     # 共享结构体、常量与纯函数
├── xuanarmor-hub/        # 分布式策略 Hub
├── xtask/              # eBPF 构建任务
├── scripts/            # 安装、卸载、基准与发布脚本
├── tests/              # 单元与集成测试脚本
├── docs/               # 架构、部署、运维、API、基准与开发文档
├── packaging/          # systemd、示例配置、容器与编排文件
├── README.md
├── README_EN.md
└── LICENSE
```

## 14. 安全边界与限制

> 完整的「现象 / 原因 / 缓解 / 现状」清单见
> [docs/capability-boundaries.md](docs/capability-boundaries.md)。

- **主机级防护**：面向单机或边缘节点的 L3-L4 防护。T 级带宽耗尽型攻击需要上游云清洗或运营商清洗，XuanArmor 无法突破物理链路上限。
- **L7 能力有限**：当前 L7 模块仅检查 TCP 首包指纹，不支持 TCP 分段重组，不提供 HTTP Flood、CC 或慢速攻击的完整应用层防御。
- **单 IP 粒度封禁**：`block_mode = "hard"`（默认）会把触发限速的 IP 写入黑名单，NAT 出口/共享代理上会连带整段出口；
  v0.5.0 新增 `block_mode = "soft"`：超限只丢包、不拉黑，流量回落自动恢复。
- **伪造源与分片绕过**：per-IP 计数对伪造源无效（v0.4.8 实测 20k pps 随机源可完全绕过）；
  v0.5.0 起 `[port_rate_limit]` 默认开启，并以 `[xdp].fragment_policy`（默认 `rate_limit`）处理
  非首片 IPv4 分片。`rate_limit` 依赖 `[port_rate_limit].enabled = true`。
- **IPv6 限制**：解析器不遍历 IPv6 扩展头，分片策略仅对 IPv4 生效；SYN Cookie 仅支持 IPv4 TCP。
- **SYN Cookie 范围**：仅支持 IPv4 TCP，采用挑战模式，仅对超过阈值的源生效。挑战包只支持 20/24 字节 TCP 头，**带 timestamps/SACK 等选项的源进入挑战态后会被丢弃**（最长 30s；否则这类 SYN Flood 会绕过防护直通内核）。**该模块为实验特性，默认关闭**，面向真实客户端的高流量服务不建议开启。
- **防护项目范围**：数据面仅匹配 IPv4 精确 IP，CIDR 由控制面展开，下限 `/24`，项目上限 8192 条。
- **规则容量限制**：`port_acl` 上限 32 条，`l7_scan.patterns` 上限 8 条，用于满足内核 7.0 verifier 的指令处理限制。
- **最小内存规格**：`[limits].refuse_memory_mb`（默认 256MB）以下拒绝启动，`min_memory_mb`（默认 512MB）以下告警；
  400MB 实例上装 nginx + XuanArmor 会导致 sshd 失联，不要用 `XUANARMOR_ALLOW_LOW_MEMORY=1` 长期绕过。
- **虚拟网卡限制**：veth 等虚拟网卡的原生 XDP_TX 存在内核异常风险，测试环境应使用 `XUANARMOR_XDP_MODE=skb`。
- **平台限制**：不支持 Windows；不支持无 BTF 的内核。
- **物理网卡基准缺失**：当前公开基准基于 veth，物理网卡、多队列、小包 pps 与延迟需在目标环境实测。
- **Hub 非高可用**：`xuanarmor-hub` 是单实例有状态服务，需要自行备份；节点侧在 Hub 不可用时仍可本地自治。

## 15. 文档索引

| 文档 | 内容 |
|---|---|
| [docs/user-guide.md](docs/user-guide.md) | 运维与安全人员使用手册。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构、数据包旅程与 BPF Maps。 |
| [docs/capability-boundaries.md](docs/capability-boundaries.md) | **能力边界与不承诺项**（现象/原因/缓解/现状）。 |
| [docs/capacity-planning.md](docs/capacity-planning.md) | **容量规划**：实测 CPU/内存、推荐规格、估算公式、map 内存与调优。 |
| [docs/deployment.md](docs/deployment.md) | 二进制、systemd、容器、K8s 与 Hub 部署。 |
| [docs/operations.md](docs/operations.md) | 日常操作、升级回滚、认证、审计链、map 告警与故障排查。 |
| [docs/dev-linux.md](docs/dev-linux.md) | 依赖安装、构建与本地测试。 |
| [docs/api.md](docs/api.md) | REST API 端点、请求与响应示例。 |
| [docs/benchmark.md](docs/benchmark.md) | 基准测试方法与数据。 |

## 16. 许可证

Apache-2.0

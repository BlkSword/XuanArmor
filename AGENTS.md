# XuanArmor — AI Agent 项目指南

> 本文件面向不了解 XuanArmor 的 AI 编码助手。项目的主要文档和代码注释使用**中文**，因此本指南也使用中文撰写；代码、命令、文件路径和标识符保持原样。

---

## 1. 项目概述

**XuanArmor**（版本 `0.5.9`，变更见 CHANGELOG）是一个基于 **eBPF/XDP** 的主机级 L3-L4 网络清洗盾，专注防御 SYN/UDP/ICMP Flood、CC、网络层扫描等攻击。

- **数据面**：用 Rust/Aya 编写的 eBPF 程序挂载在 Linux XDP 钩子上，在包进入内核网络协议栈之前完成过滤/丢弃/挑战。
- **控制面**：Rust + Tokio + axum，提供 REST API、中文 Web Dashboard、CLI、TUI、审计日志、持久化与告警。
- **目标产物**：单二进制静态链接（musl），只需要 `xuanarmor` 一个可执行文件即可运行。

> **重要限制**：XuanArmor 是主机级清洗盾，不能突破物理带宽上限；T 级带宽耗尽型攻击需要上游云厂商清洗。SYN Cookie 代理仅支持 IPv4 TCP（降级式挑战：仅 SYN Flood 源进入 Cookie 挑战，正常连接直通）；L7 扫描仅检查 TCP 首包；防护项目按精确 IP 匹配（target_ips 留空或写 `*` 表示「所有目标」，用 addr=0 通配键；CIDR 由控制面展开，下限 /24，IPv6 目标暂不匹配，DEFEND 动作复用全局防御模块并按 `enabled_modules` 位图过滤，未配置模块视为全开）。

---

## 2. 技术栈与运行环境

### 2.1 开发/运行环境

- **操作系统**：Linux（内核 >= 5.10），必须启用 **BTF**：
  ```bash
  ls /sys/kernel/btf/vmlinux
  ```
- **权限**：root，或具备以下 capability：
  `CAP_BPF`、`CAP_NET_ADMIN`、`CAP_NET_RAW`、`CAP_PERFMON`、`CAP_IPC_LOCK`
- **Rust**：
  - stable：用于用户态（`x86_64-unknown-linux-musl`）。
  - nightly：用于 eBPF（`bpfel-unknown-none`，需要 `rust-src`）。默认使用经验证的 `nightly-2026-07-31`（最新 nightly 的 LLVM 可能与 bpf-linker/内核 verifier 不兼容），可用 `XUANARMOR_EBPF_TOOLCHAIN` 覆盖。
  - `XUANARMOR_XDP_MODE=skb|generic`：强制 SKB 模式挂载，用于规避 veth/虚拟网卡上原生 XDP_TX 可能触发的内核问题。
  - `XUANARMOR_TEST_XDP_MODE=skb`：`tests/netns_test.sh` 专用，让所有测试实例继承 SKB 模式。
  - `XUANARMOR_ALLOW_LOW_MEMORY=1`：跳过 `[limits].refuse_memory_mb` 的启动内存预检（v0.5.0，不推荐）。
  - 内核 7.0 verifier 对复杂 XDP 程序更严格；PORT_ACL 上限 32、L7 模式上限 8 是为了低于 100 万指令处理上限。
- **构建工具**：LLVM / clang、`bpf-linker`。
- **注意**：Aya 用户态依赖 Linux API，**无法在 Windows 上直接编译或运行**；代码编辑可以在 Windows 完成，构建和测试必须在 WSL2 / 虚拟机 / 远程 Linux 上执行。

### 2.2 核心技术栈

| 层面 | 技术 |
|---|---|
| 数据面 | Rust + Aya (`aya-ebpf`, `aya-log-ebpf`)，eBPF/XDP |
| 控制面 | Rust + Tokio + axum + clap |
| 持久化 | redb（嵌入式 KV） |
| 终端 UI | ratatui + crossterm |
| 网络客户端 | reqwest（rustls-tls） |
| 序列化 | serde / serde_json / toml |
| 日志 | tracing + tracing-subscriber |

---

## 3. 代码组织

这是一个 Cargo Workspace，根目录 `Cargo.toml` 定义了 5 个成员：

```text
.
├── xuanarmor/            # 用户态控制面（主二进制）
├── xuanarmor-common/     # 内核态/用户态共享类型
├── xuanarmor-ebpf/       # eBPF/XDP 数据面
├── xuanarmor-hub/        # 分布式策略聚合 Hub
└── xtask/              # 构建任务封装
```

### 3.1 `xuanarmor`（用户态控制面）

主二进制入口：`xuanarmor/src/main.rs`，提供 CLI 子命令和守护进程生命周期管理。

主要模块：

- `main.rs`：CLI（`start` / `status` / `block` / `unblock` / `reload` / `check` / `tui` /
  `reset-token` / `upgrade` / `detach` / `tune`）与守护进程启动流程；`--version` 打印版本。
- `tune.rs`：内核收包调优（v0.5.4）。按 XDP 模式选择策略：generic 用 RPS/RFS +
  NAPI 预算，native 用网卡中断亲和性 + NAPI 预算；原值写入 `<store_path 目录>/tune-state.json`，
  `--revert` 完整还原，`--dry-run` 只打印计划。
- `config.rs`：`/etc/xuanarmor/config.toml` 的解析、默认值与校验。
- `control.rs`：封装所有 eBPF Map 操作、配置热加载、持久化规则恢复（2056 → 1455 行）。
- `control_maps.rs`：把配置同步进 BPF map（L7 指纹 / 防护项目 / 端口 ACL / 白名单 / 黑名单 /
  GeoIP LPM Trie），从 `control.rs` 拆出（P2-16）。
- `state.rs`：内存中的统计状态（PPS/DPS、Top 攻击源、Trust Score 分布等）。
- `event_consumer.rs`：消费 eBPF Ring Buffer 事件。
- `web.rs`：axum HTTP 服务（控制台静态资源、REST API、Prometheus `/metrics`、审计 SSE）；
  v0.5.2 起监听器使用 `SO_REUSEPORT` 并支持优雅关闭。
- `http_layers.rs`：HTTP 通用层（请求日志、1 MiB 请求体上限、响应 gzip、安全响应头、
  统一 JSON 错误类型），从 `web.rs` 拆出（P2-16）。
- `node_stats.rs`：`/api/stats` 快照与 Prometheus `/metrics` 渲染，从 `web.rs` 拆出。
- `api_rate_limit.rs`：全局 API 令牌桶限流（按源 IP；默认 200 req/s、突发 400，
  超限 429 + `Retry-After`；`XUANARMOR_API_RATE_LIMIT` 可调，0 关闭）。
- `apictl.rs`：上游编排 API（v0.5.3）：`/api/version`、`/api/openapi.json`、
  `/api/config/validate`、`/api/policy`（读取/原子下发，支持 dry-run 与 `Idempotency-Key`）、
  `/api/events`（游标）与 `/api/events/stream`（SSE）、`/api/tokens`（多 Token 管理）。
- `xdp_link.rs`：XDP 挂载生命周期（v0.5.2）。把 XDP 程序挂成 BPF link 并 pin 到 bpffs
  （`[xdp].persist_link`，默认 true），进程退出后旧程序继续过滤，新进程用 `bpf_link_update`
  原子替换；`pin_path` 不可用时回退 `/run/xuanarmor-bpf`。
- `upgrade.rs`：`xuanarmor upgrade`（v0.5.2）平滑升级：校验 → 备份 → 停服 → 安装 → 启动 →
  `/ready` 健康检查 → 失败自动回滚；支持 `--rollback`、`--no-systemd --pid`、`--exec-prefix`。
- `auth.rs`：Bearer Token 认证；本机 `127.0.0.1/::1` 自动跳过校验。支持多 Token：
  `admin` / `operator` / `readonly` 角色与作用域（`[[api_tokens]]`），兼容 `api_token`、
  `readonly_token`；`GET /api/auth/check` 返回当前角色。
- `audit.rs`：审计日志后端（内存 / JSON Lines 文件）；v0.5.0 起文件后端写入
  `seq`/`prev_hash`/`hash` 哈希链，并提供 `verify_chain()` 供 `GET /api/audit/verify` 使用。
- `store.rs`：基于 redb 的规则持久化。
- `adaptive.rs`：自适应阈值引擎。同一源 IP 在 `window_s` 内累计 `threshold` 次**规则丢弃**后追加黑名单
  （封禁时长取 `block_duration_s`，不是逐次递增）。计数前先经 `should_count(rule_id)` 过滤：
  数据面已自行封禁的模块（黑名单 / SYN/UDP/ICMP Flood / GeoIP / 自适应自身）一律不计数；
  `[rate_limit].block_mode = "soft"` 时 `rate_limit` 与 `port_rate` 也不计数，避免用户态代替数据面
  写黑名单把 soft 语义架空（v0.5.9）；`[adaptive].ignore_modules` 可再按环境排除（如 port_rate）。
- `danger.rs`：系统危险信号监测（CPU/内存/DPS 异常时调整全局防御等级）。
- `geoip.rs`：GeoIP / ASN CIDR 列表加载。
- `threat_intel.rs`：自定义威胁情报 feed 同步。
- `hub_client.rs`：分布式 Hub 同步客户端。
- `blacklist_sync.rs`：将 `BLACKLIST` Map 中的动态命中同步到 redb，供 Hub 上报。
- `alert.rs`：告警 Webhook。
- `tui.rs`：终端 Dashboard。
- `health.rs`、`timeseries.rs`、`ip.rs`、`time.rs`、`login_limiter.rs`：辅助模块。

Web 控制台前端是**独立的 Vue 3 + TypeScript 工程**，位于 `console/`（Vite 6 + `vite-plugin-singlefile` 构建为**单文件 HTML**），构建产物 `console/dist/index.html` 复制到 `xuanarmor/web/app.html`，由 `web.rs` 通过 `include_str!("../web/app.html")` 嵌入二进制：

- `console/src/views/`：11 个页面（overview / analytics / attacks / packets / audit / lists / rules / orchestrate / nodes / settings / login），单文件 hash 路由，无服务端 fallback。导航按任务分 4 组（指挥 / 调查 / 拦截 / 平台）；v0.5.8 起「编排」更名为「防护项目」，全局模块开关移到 设置 › 防护默认值，页面骨架统一为「标签页 + 工具条 + 批量条 + 表格 + 详情面板」；旧路径（`/access`、`/geoip`、`/l7`、`/modules`、`/projects`、`/hub`）重定向到新页面。架构说明见 `design/console-v3/IA.md`。
- `/analytics`（分析，v0.5.5）是唯一的**回看**页，短窗口（≤24h）走 10s 采样、长窗口（7d/30d）走
  `/api/metrics/rollup?hours=` 的小时桶（`timeseries.rs` 里 30 天环形，桶内存增量、API 累加成累计值，
  前端逻辑与 series 一致）。时序点自 v0.5.5 起还带 `port_rate_blocked` / `fragment_blocked` /
  `conn_track_blocked` / `tcp_rst_sent` 与四个信任分瞬时值。`/api/metrics/series` 的 24h 环形缓冲（10s 采样，
  按时长自动降采样）提供流量/拦截率趋势；每个时序点带的 `*_blocked` 累计计数在**前端相邻两点相减**
  得到区间增量（后端降采样保留桶内最后一个累计值，所以差分准确），用于「拦截原因构成」与窗口合计；
  事件构成与 Top 来源取 `/api/attack-events` 的服务端窗口（最多 1000 条）。可导出 CSV。
- `console/src/api/`：`client.ts` 统一 HTTP 封装（live / mock 自适应、字段归一化）、`mock.ts` 演示数据、`types.ts` DTO。
- `console/src/components/`：自研组件（TopBar / SideNav / BrandLogo / HeroStatus / ScrubFlow / KpiCard / PanelCard /
  LineChart / BarList / Sparkline / SlideDrawer / ModalDialog / CommandPalette / ToastHost / ToggleSwitch / TagPill /
  UiSelect）。
  **图表不使用第三方库**：`LineChart`（SVG 折线/面积 + 悬停十字线 + 攻击开始标注；高波动下按桶聚合 + 自适应平滑 + 显式三次贝塞尔，并用桶内 min/max 画极淡包络带，避免低流量整数抖动变成「密集横线」）、`BarList`（横向条形）、
  `Sparkline` 均为手写 SVG；单文件产物约 487KB（gzip 约 185KB，含内嵌字体），此前含 ECharts 时为 1.26MB。
  动效全部手写、零依赖（页面淡入、卡片入场错峰、KPI 数字滚动 `composables/useTicker`、条形生长、抽屉/弹窗/Toast
  进出场、页签下划线、威胁线、流量示意流动与盾牌脉冲），并在 `prefers-reduced-motion` 下关闭。
- `console/src/styles/app.css`：设计系统 v4「墨甲」（2026-12-05）——用光分层（画布 / 凹陷 / 卡片 / 悬停 / 浮层
  五层亮度差，卡片内部不画线）、颜色有立场（accent=可交互/放行、danger=丢弃/危险、warn=挑战/注意、ok=健康）、
  数字等宽右对齐、密度可调（标准行高 40px / 紧凑 34px）；深色为默认，浅色为「霜甲」（`html[data-theme=light]`），
  `store.theme` 支持 system/light/dark（默认 dark），`?theme=dark|light`、`?density=compact` 可临时覆盖。
  旧的 `html[data-palette]` 四套色板（teal / lime / mono / classic）已移除；设置页「外观」改为 主题 + 密度。
  字体内嵌 Geist / Geist Mono（OFL-1.1）。页面独有布局放在 `console/src/styles/pages/<视图>.css`。
  `scripts/visual-check.mjs`（逐视图布局 / 对比度 / 字号自检 + 截图到 `console/design-preview/v4/`）与
  `scripts/inspect.mjs`（组件命中地图 + 亮度地图）是改完页面后的自检工具。方案与原型见 `design/console-v4/`。
- 威胁情报 feed 列表（v0.5.5）：`GET /api/threat-intel` 返回配置里的 feed 与进程内最近同步状态
  （`last_sync_ns`/`last_added`/`last_skipped`/`last_error`），名单页「情报源」据此展示；此前只有
  `POST /api/threat-intel/sync`，控制台只能显示一个数量。防护项目新增 `enabled` 字段（停用只保留配置、
  不写入数据面 map），并校验名称非空且唯一（改名按原名称定位，不会留下旧条目）。
- 全局交互（v0.5.5）：时间范围 15m/1h/6h/24h 由 `stores/app` 统一持有并写进 URL（`?range=6h`），
  总览与分析页共用同一窗口；`g` 前缀跳页（`g o/a/e/p/u/l/r/n/s`）、`⌘K`/Ctrl+K 全局搜索（IPO 对象直达
  抽屉或封禁）、`/` 打开搜索、`r` 刷新；`/attacks` 内 `j/k` 移动、`x` 选择、`b` 封禁、`Enter` 详情。
  路由切换会自动关闭对象抽屉。设计系统 v4 移除了顶栏常驻搜索框（让位给页面标题与状态），全局搜索只保留
  `⌘K`/Ctrl+K 与 `/` 两个入口；页面内工具条的筛选搜索保留。
- 下拉统一使用 `components/UiSelect.vue`（原生 `<select>` 已全部移除）：Teleport 浮层 + 固定定位 + 视口翻转 +
  键盘 ↑↓/Home/End/Enter/Space/Esc/Tab + 首字母跳转，`role=combobox/listbox/option`，样式在 `styles/app.css` 的
  `.ui-select*`；新增下拉请用它与 `components/select.ts` 的 `SelectOption` 类型，不要退回原生 `<select>`。
- `console/design-preview/`：设计原型 `prototype.html` 与页面截图（非构建产物）。
- Hub 自带控制台（`xuanarmor-hub/src/dashboard.html`、`login.html`）是独立的零构建单文件页面，**同样使用 v4「墨甲」token**（暗色默认 + 浅色、KPI 卡、节点/策略面板、解封确认弹窗、审计链状态、5s 自动刷新）；改 Hub 页面时保持与主控制台一致的 token 值与交互习惯，不要退回旧蓝灰配色。
- `console/src/stores/`、`console/src/router/`：状态管理与路由导航分组。
- 认证：登录后由后端下发 `xuanarmor-token` HttpOnly Cookie；**前端不得把令牌写入 localStorage**（v0.4.8 起已移除该行为）。
- 改前端后必须重新构建并同步嵌入文件，否则 `app.html` 与源码漂移：
  ```bash
  cd console && npm run build && cp dist/index.html ../xuanarmor/web/app.html
  ```
  CI 的 `console-build` job 会构建并校验两者一致。
- 旧版控制台资源 `xuanarmor/web/{index.html,css/,js/}` 与 `xuanarmor/src/{dashboard.html,echarts.min.js,login.html}` 均已删除（v0.4.7）；历史实现见 `git log --all -- xuanarmor/web`。

### 3.2 `xuanarmor-ebpf`（内核态数据面）

`#![no_std]` eBPF 程序，入口 `src/main.rs`，XDP 程序名为 `xuanarmor`。

主要模块：

- `main.rs`：`xuanarmor` XDP 主流程：解析 → 白名单 → 端口 ACL → 黑名单 → 防护项目（DEFEND 记录 `project_flags` 位图）→ GeoIP（block/allow + default_action）→ 可选连接跟踪（仅启用时）→ TCP（SYN Proxy / SYN Flood）→ UDP Flood（per-IP + per-port）→ ICMP Flood → L7 扫描 → 速率限制 → 决策；非首片 IPv4 分片按 `[xdp].fragment_policy` 处理（默认 `rate_limit` 按「协议 + 0 端口」聚合限速，`drop` 直接丢弃，`pass` 跳过 L4 模块）。
- `parser.rs`：有界读取 Ethernet / IPv4 / IPv6 / TCP / UDP / ICMP 头部。
- `maps.rs`：BPF Maps 定义。
- `blacklist.rs`：LRU Hash 黑名单查询。
- `port_acl.rs`：端口/协议 ACL（按 `RuntimeConfig.port_acl_count` 循环，空表跳过）。
- `rate_limit.rs` / `rate_counter.rs`：指数衰减滑动窗口速率限制。
- `port_rate.rs`：按目的端口固定窗口限速（v0.4.6，防换源 IP 绕过；不使用指数衰减——包间隔 < 1 tick 时整数衰减失效，counter 单调增长误伤低速率流量）。v0.5.0 起默认开启，并覆盖 TCP/UDP/ICMP 与非首片分片（分片 key 为 `dport=0`）。
- `udp_flood.rs` / `icmp_flood.rs`：无连接 Flood 检测。
- `l7_scan.rs`：TCP 首包指纹扫描。
- `tcp_reset.rs`：丢弃 TCP 包时回复 RST。
- `trust.rs`：IP 双向信誉评分。

### 3.3 `xuanarmor-common`（共享类型）

- `lib.rs`：`#[repr(C)]` 的共享结构体，如 `IpKey`、`DropEvent`、`BlockEntry`、`GlobalStats`、规则 ID 常量等。
- `pure.rs`：无副作作用工具函数。

Feature 拆分：`serde`（仅 serde 派生，Hub 使用，不拉 aya → 可在 Windows/CI 直接编译检查）；
`userspace`（= `serde` + aya `Pod` 实现，节点用户态使用）；eBPF 侧不启用任何 feature（`no_std`）。

### 3.4 `xuanarmor-hub`（分布式策略聚合中心）

独立二进制 `xuanarmor-hub`。

主要模块：

- `main.rs`：命令行参数解析与服务启动。
- `api.rs`：Hub REST API（节点注册、策略推/拉、规则包下发）。
- `auth.rs` / `tls.rs`：Token 认证与 TLS 配置。
- `registry.rs`：节点注册表与超时清理。
- `store.rs`：基于 redb 的策略存储。
- `models.rs`：Hub 数据模型。
- `feed.rs`：Hub 统一下发威胁情报 feed。
- `limiter.rs`：API 令牌桶限流。按**认证身份**分桶（master token 下按源 IP），
  带空闲淘汰与容量上限；`GET /health` 为无认证存活检查。
- `audit.rs`：Hub 审计落盘（JSON Lines + sha256 哈希链，`GET /api/v1/audit/verify` 校验），
  `--audit-log` 指定路径、`--no-audit` 关闭。

---

## 4. 构建命令

### 4.1 安装依赖

```bash
rustup toolchain install nightly-2026-07-31 --profile minimal --component rust-src
rustup target add x86_64-unknown-linux-musl
# bpfel-unknown-none 是 tier-3 目标，由 -Z build-std=core 现场构建，无需 rustup target add

# Debian/Ubuntu（musl 静态构建需要 musl-gcc）
sudo apt-get install -y llvm clang libelf-dev musl-tools zstd
sudo ln -sf /usr/bin/musl-gcc /usr/local/bin/x86_64-linux-musl-gcc

# bpf-linker 必须用固定版本 0.10.4（官方预编译资产后缀是 .tar.zst）
# 实测 bpf-linker 0.12.0 + nightly-2026-07-31 会生成被 verifier 拒绝的代码（R11 is invalid）
curl -fsSL -o /tmp/bl.tar.zst https://github.com/aya-rs/bpf-linker/releases/download/v0.10.4/bpf-linker-x86_64-unknown-linux-musl.tar.zst
zstd -d -f /tmp/bl.tar.zst -o /tmp/bl.tar && sudo tar -xf /tmp/bl.tar -C /usr/local/bin
```

> verifier 只在 attach 时校验：**编译通过 != 能挂载**。改数据面后必须跑
> `tests/netns_test.sh`，或用 `XUANARMOR_XDP_MODE=skb` 在 dummy 网卡上实际挂载一次。

### 4.2 常用构建命令

```bash
# 仅构建 eBPF（release）
cargo xtask build-ebpf

# 构建 eBPF + 用户态静态二进制（release）
cargo xtask build

# 构建并运行（默认网卡 eth0）
cargo xtask run --iface eth0

# 完整发布产物（二进制 + eBPF + 可选 DEB/RPM）
bash scripts/build-release.sh

# 一键从源码构建并安装到本机（/usr/local/bin、/etc/xuanarmor、systemd）
sudo bash scripts/install.sh --build
```

构建产物：

- 用户态：`target/x86_64-unknown-linux-musl/release/xuanarmor`
- eBPF：`target/bpfel-unknown-none/release/xuanarmor`
- 发布包：`dist/xuanarmor-x86_64-unknown-linux-musl`、`dist/xuanarmor.bpf.o`，以及可选的 `.deb` / `.rpm`。

---

## 5. 代码风格与静态检查

项目使用标准 Rust 风格：

```bash
# 格式化检查
cargo fmt --check

# Clippy（用户态）
cargo clippy --workspace --exclude xuanarmor-ebpf -- -D warnings

# Clippy（eBPF，需要 nightly + bpf target；工具链与构建保持一致）
cargo +nightly-2026-07-31 clippy --package xuanarmor-ebpf --target bpfel-unknown-none -Z build-std=core -- -D warnings

# xtask 一键执行 fmt + clippy + test
cargo xtask test
```

- 代码注释主要使用中文，技术术语与标识符保持英文。
- 错误处理以 `anyhow` 为主。
- **提交身份**：提交前确认 `git config user.name` / `user.email` 是仓库约定身份
  （`XiaoHei <148538236+BlkSword@users.noreply.github.com>`），不要用运行环境默认的
  `dsh-agent <agent@local>`——后者会污染提交历史，清理需要重写历史 + force push。
- eBPF 侧必须 `#![no_std]`，避免使用分配器或 panic 处理（panic handler 已在 `main.rs` 定义）。
- 共享结构体必须 `#[repr(C)]`，内核态与用户态字段对齐一致。

---

## 6. 测试命令

### 6.1 单元测试

```bash
cargo test --workspace --exclude xuanarmor-ebpf
```

> 集成测试全部是 root + Linux netns 的 shell 脚本（索引见 `tests/README.md`）。原先的
> `tests/integration_tests.rs`（`assert!(true)`，且不属于任何 crate、`cargo test` 从未编译）
> 已于 2026-11 删除。

### 6.2 集成测试（需要 root + Linux）

```bash
# 单节点防御能力（netns + veth）
sudo bash tests/netns_test.sh

# 黑名单原因链 + 限速计数维度（dport_grouping）
sudo SKIP_BUILD=1 bash tests/blacklist_reason_test.sh

# SYN Proxy 对带 TCP 选项 SYN 的兜底丢弃
sudo SKIP_BUILD=1 bash tests/syn_proxy_options_test.sh

# 本地压测：混合洪水 soak + 黑名单 map 饱和
sudo SKIP_BUILD=1 DURATION=60 SATURATE=10000 bash tests/stress_local.sh

# 完整攻防场景
sudo bash tests/full_attack_test.sh

# 分布式 Hub-Node 端到端
sudo bash tests/hub_node_test.sh
```

这些脚本会：

1. 自动构建 eBPF 与用户态 release 二进制。
2. 创建 `xuanarmor-server` / `xuanarmor-client` 两个 network namespace 与一对 veth。
3. 启动 `xuanarmor` 并验证黑名单、速率限制、SYN/UDP/ICMP Flood、L7 指纹、RST 回包、GeoIP、热加载、Hub 同步等场景。

可设置 `SKIP_BUILD=1` 跳过构建：

```bash
sudo SKIP_BUILD=1 bash tests/netns_test.sh
```

### 6.3 基准测试

```bash
cargo build --package xuanarmor --target x86_64-unknown-linux-musl --release
sudo bash scripts/benchmark.sh
```

可调环境变量：`PACKETS`（默认 200000）、`INTERVAL`（默认 `u1`）。

---

## 7. 配置与运行

### 7.1 配置文件

默认路径：`/etc/xuanarmor/config.toml`。
完整示例：`packaging/config.example.toml`。

关键配置段：

- `interface` / `web_bind`：XDP 挂载网卡与 Web/API 监听地址（默认 `0.0.0.0:8720`）。
- `api_token` / `readonly_token`：读写 Token 与只读 Token（v0.5.0）；只读 Token 仅允许 GET/HEAD/OPTIONS。
- `[[api_tokens]]`：上游应用多 Token（name/token/role/scopes），角色 `admin`/`operator`/`readonly`，
  作用域 `read`/`write`/`policy`/`events`/`system`/`*`（v0.5.2 未发布）。
- `whitelist` / `blacklist`：启动时加载的静态 CIDR 白名单与永久黑名单。
- `[xdp]`：XDP 挂载策略（`mode = auto|native|generic`、`disable_offloads`、`auto_reattach`）、
  `fragment_policy = pass|rate_limit|drop`（v0.5.0，默认 `rate_limit`，按「协议 + 0 端口」聚合限速）、
  `persist_link = true`（v0.5.2，退出时保留 XDP 挂载）与 `pin_path = "/sys/fs/bpf"`（pinned link 所在 bpffs）。
- `[limits]`：启动内存预检（v0.5.0）——`min_memory_mb`（默认 512，告警）、
  `refuse_memory_mb`（默认 256，拒绝启动），`XUANARMOR_ALLOW_LOW_MEMORY=1` 可强制启动（不推荐）。
- `[rate_limit]`：per-IP 速率限制（默认 threshold=2000、封禁 120s；threshold 是"突发信用"，
  稳态 ≈ 每 tick 到达数/(1-decay)，默认约对应 2500pps 持续速率）；`block_mode = hard|soft`
  （v0.5.0，默认 hard；soft 只丢包不拉黑，适合 NAT 出口/共享代理）。
- `[syn_proxy]`：IPv4 SYN Cookie 代理开关。
- `udp_flood_enabled` / `icmp_flood_enabled`：无连接 Flood 防护顶层开关。
- `[l7_scan]`：TCP 首包指纹匹配。
- `[adaptive]`：同一源 IP 在窗口内反复触发规则 → 追加黑名单；`ignore_modules` 指定不参与计数的规则名
  （可用值见 `crate::adaptive::RULE_NAMES`），软限速模式下自动排除 `rate_limit` / `port_rate`（v0.5.9）。
- `[geoip]`：国家/ASN CIDR 封禁（block 列表）；`default_action="drop"` 时仅放行 allow_countries/allow_asns。
- `[threat_intel]`：自定义威胁情报 feed。
- `[trust_score]`：IP 双向信誉引擎（v0.4.0）；`add_divisor`/`sub_divisor` 已接入数据面。
- `[danger_signal]`：系统危险信号监测（v0.4.0）。
- `[port_acl]`：端口/协议级 allow/drop 规则。
- `[port_rate_limit]`：按目的端口（协议+端口）固定窗口限速，防换源 IP 绕过（v0.4.6，
  **v0.5.0 起默认开启**；覆盖 TCP/UDP/ICMP 与非首片分片，命中计 `port_rate_blocked`）。
- `[[ip_groups]]`：命名 IP 组（v0.5.8）。名单（whitelist/blacklist）与防护项目 `target_ips` 可用 `@组名` 引用；
  控制台可增删改，持久化在 redb 的 `ip_groups` 表（配置为空时以 redb 为准）。
- `[audit]`：文件审计（v0.5.9 起默认 `enabled = true`）。写 JSON Lines 并维护 `seq/prev_hash/hash` 哈希链，
  `GET /api/audit/verify` 校验；文件不可写时回退内存后端。
- `[protection_projects]`：防护项目分组（v0.4.6 起 PASS/DROP 数据面生效，DEFEND 按 `enabled_modules` 位图过滤全局防御模块）。
- `[hub]`：分布式 Hub 同步配置（v0.4.2）。
- `[packet_log]`：采样包日志（v0.4.2）。

### 7.2 CLI 子命令

```bash
# 启动守护进程
sudo xuanarmor start --config /etc/xuanarmor/config.toml

# 查看状态（本机免 token）
xuanarmor status

# 实时封禁/解封 IP（0 秒表示永久）
xuanarmor block 192.0.2.1 --duration 300
xuanarmor unblock 192.0.2.1

# 重新加载配置
xuanarmor reload

# 校验配置
xuanarmor check --config /etc/xuanarmor/config.toml

# 启动 TUI
xuanarmor tui

# 重置 Web 控制台 Token（16 位十六进制，仅 admin；写回 config.toml）
xuanarmor reset-token

# 内核收包调优（v0.5.4）：generic 走 RPS/RFS，native 走中断亲和性
sudo xuanarmor tune --dry-run
sudo xuanarmor tune
sudo xuanarmor tune --revert
```

### 7.3 热加载

修改配置后无需重启：

```bash
sudo systemctl reload xuanarmor
# 或
sudo kill -HUP $(pidof xuanarmor)
```

### 7.4 Web Dashboard 与 API

- Dashboard：`http://<host>:8720/`
- Prometheus 指标：`http://<host>:8720/metrics`
- REST API：详见 `docs/api.md`（含「上游编排 API」：策略原子下发、事件游标/SSE、多 Token 管理、OpenAPI）
- 审计 SSE：`GET /api/audit/stream`

认证：未设置 `api_token` 时，进程会生成随机 Token 并要求外部请求携带 `Authorization: Bearer <token>`（不存在匿名外部模式）；显式设置 `api_token` 后以其为准。本机 CLI（`127.0.0.1/::1`）自动跳过校验，但带 `X-Forwarded-For`/`X-Real-IP`/`Forwarded` 头的反向代理请求不再享受该豁免。
v0.5.0 起新增只读 Token：`GET /api/auth/check` 返回 `{"role":"admin"|"readonly"}`；只读角色仅允许
GET/HEAD/OPTIONS，写操作返回 403；`GET /api/map-usage` 与 `GET /api/audit/verify` 为新增只读端点。

---

## 8. 部署方式

### 8.1 systemd

`packaging/xuanarmor.service` 配置了最小权限运行：

```bash
sudo systemctl enable --now xuanarmor
sudo systemctl reload xuanarmor   # SIGHUP 热加载
sudo journalctl -u xuanarmor -f
```

默认持久化路径：`/var/lib/xuanarmor/rules.redb`；审计日志路径：`/var/log/xuanarmor/audit.log`。

### 8.2 容器

```bash
docker run -d --name xuanarmor \
  --cap-add BPF --cap-add NET_ADMIN --cap-add NET_RAW \
  --cap-add PERFMON --cap-add IPC_LOCK \
  -v /etc/xuanarmor/config.toml:/etc/xuanarmor/config.toml:ro \
  -p 8720:8720 \
  ghcr.io/blksword/xuanarmor:v0.5.9
```

### 8.3 分布式 Hub

启动 Hub：

```bash
xuanarmor-hub --bind 0.0.0.0:9930 --token "your-hub-token"
```

节点配置示例：

```toml
[hub]
enabled = true
urls = ["https://hub.example.com:9930"]
node_name = "web-tier-01"
token = "your-hub-token"
sync_pull_interval_s = 10
sync_push_interval_s = 5
sync_rules_enabled = true
```

生产环境强烈建议在 Hub 前使用 nginx/Caddy 做 TLS termination。

---

## 9. 安全注意事项

- **必须 root 或高权限 capability**：加载 XDP/eBPF 程序需要 `CAP_BPF` / `CAP_NET_ADMIN` 等，无法以普通用户运行。
- **Token 管理**：建议显式设置 `api_token`；若未设置，系统会生成随机 Token 并只在日志中输出前缀。首次使用可在本机执行 `xuanarmor reset-token` 生成并打印新 Token，或在 CLI/TUI 上用 `--token`/`XUANARMOR_API_TOKEN` 访问远程实例。Hub 支持 `--node-tokens-file`（每行 `node_name:token`），节点专属 Token 会以认证节点名为准，避免请求体伪造。
- **只读 Token（v0.5.0）**：`readonly_token` 仅用于监控抓取/只读大屏（GET/HEAD/OPTIONS），
  写操作返回 403；不能用于控制台登录；修改两个 Token 都需要重启服务生效。
- **审计与持久化**：动态规则写入 redb（`store_path`），审计日志可开启文件后端；确保这些目录的权限正确，避免敏感信息泄露。
- **威胁情报**：feed URL 通过 `reqwest` + `rustls-tls` 拉取，但仍应只使用可信来源。
- **Hub 通信**：节点与 Hub 之间使用共享 Bearer Token；生产环境务必启用 TLS，并确保 `node_name` 在集群内唯一，避免策略回环。
- **持久化策略回环规避**：`RuleStore` 加载持久化规则时会跳过 `BLACKLIST` reason，防止旧动态黑名单在配置变更后覆盖新配置。
- **SYN Cookie 密钥**：启动时随机初始化，并每分钟轮换一次。

---

## 10. 已知约束与边界

- **Windows**：无法直接编译或运行，请在 Linux/WSL2/VM 中构建测试。
- **SYN Cookie 代理**：仅 IPv4 TCP；采用降级式挑战，只有超过 SYN Flood 阈值的源会被 Cookie 挑战并暂时拉黑，正常连接与合法客户端验证后直通（v0.4.2 曾因 verifier 问题临时禁用，v0.4.6 恢复）。
  **该模块默认开启，仅对超过 SYN Flood 阈值的源发起 Cookie 挑战。**
  - Cookie 有效熵 v0.4.8 起为 30 位（原 24 位），仍不足以对抗有算力的定向爆破；
  - 仅 IPv4；不支持 IPv6 挑战；
  - 20–60 字节 TCP 头（含 timestamps/SACK）已可通过 `bpf_xdp_adjust_tail` 截断重建挑战，
    但带 IP option 或携带数据的 SYN 仍会被直接 DROP；被挑战源的合法连接最长 30s 内失败
    （`CHALLENGE_TIMEOUT_NS`）；
  - 面向真实客户端的高流量服务建议关闭该模块、改用 SYN Flood 检测 + 限速。
- **L7 扫描**：仅检查 TCP 首包前若干字节，不支持 TCP 分段重组，也不防御 HTTP Flood / CC / 慢速攻击。
  非首片 IPv4 分片的处理由 `[xdp].fragment_policy` 控制（v0.5.0，默认 `rate_limit` 按「协议 + 0 端口」
  聚合限速，`drop` 直接丢弃，`pass` 跳过 L4 模块）；IPv6 扩展头/分片不解析，仅能做源地址级判断。
- **限速超限处置**：`[rate_limit].block_mode = hard|soft`（v0.5.0）。`hard`（默认）把超限 IP 写入黑名单，
  对 NAT 出口/共享代理会连带整段出口；`soft` 只丢弃超限包、不拉黑，流量回落自动恢复。
  作用于全局限速、UDP Flood、ICMP Flood。
- **伪造源绕过**：per-IP 计数对伪造随机源无效（v0.4.8 实测 20k pps 全 PASS、RATE_MAP 打满）；
  v0.5.0 起 `[port_rate_limit].enabled` 默认 `true`，按「协议 + 目的端口」聚合限速兜底
  （命中计 `port_rate_blocked`，规则 ID `PORT_RATE=15`）。这是"限速兜底"，不是源 IP 识别。
- **启动资源预检**：`[limits]`（v0.5.0）在加载 eBPF 前读取 `/proc/meminfo`：低于
  `refuse_memory_mb`（默认 256）拒绝启动，低于 `min_memory_mb`（默认 512）告警。
  400MB 实例上装 nginx + XuanArmor 会导致 sshd 失联，不要用 `XUANARMOR_ALLOW_LOW_MEMORY=1` 长期绕过。
- **防护项目**：按 目的 IPv4 + 端口 + 协议 精确匹配；`target_ips` 留空（或 `*`/`any`/`0.0.0.0/0`）表示「所有目标」，数据面用 `addr=0` 通配键、优先级低于精确项目，仅存在通配项目时才多查两档（`RuntimeConfig.project_wildcard`）。CIDR 下限 /24，IPv6 目标暂不匹配；PASS/DROP 在数据面生效，DEFEND 按 `enabled_modules` 位图过滤全局防御模块（SYN_FLOOD/UDP_FLOOD/ICMP_FLOOD/RATE_LIMIT/L7_SCAN/GEOIP/CONN_TRACK 生效；PORT_ACL/TCP_RESET/ADAPTIVE 位保留、前端不再展示）。
- **认证**：控制台 Token 16 位十六进制（64 bit）；回环免认证豁免要求 Host 也是回环且无代理头，可用 `trust_loopback = false` 关闭；`POST /api/auth/reset-token` 仅 admin；登录限流为「客户端层 5 次锁定 + 对端 IP 30 次」双层。
- **XDP 挂载**：由 `[xdp].mode` 控制（auto/native/generic，默认 auto）。native 失败时按
  `disable_offloads` 尝试关闭 virtio_net 的 rx-gro-hw/tx-checksum 后重试；仍失败则
  auto 回退 generic（native 模式直接报错退出，避免静默降级）。
  已知限制：virtio_net 在宿主机开启 GRO_HW/CSUM 时会拒绝 native XDP，`ethtool -k` 显示
  `rx-gro-hw: on [fixed]` 时 guest 侧无解，只能跑 generic（性能显著低于 native）。
  挂载状态由后台任务每 15s 校验：程序被摘掉时 `/ready` 返回 503 并自动重挂。
  v0.5.2 起程序以 BPF link 挂载并 pin 到 bpffs（`persist_link = true`），进程停止后仍继续过滤；
  彻底卸载用 `xuanarmor detach`，或把 `persist_link` 设为 `false` 恢复退出即卸载。
  容器/自定义 mount namespace 中需保证 bpffs 在启动前已挂载（否则回退 `/run/xuanarmor-bpf`）。
- **eBPF 构建**：debug 构建因 `overflow-checks` 与未内联代码容易导致 verifier/bpf-linker 失败，因此工作空间默认 `opt-level = 3`；发布构建使用 `panic = abort`、`lto = true`、`strip = true`。
- **控制台大数据量（v0.5.4）**：列表接口全部服务端分页 —— `GET /api/blacklist`（默认 200/页，
  可 `q`/`reason`/`origin` 过滤）、`GET /api/attack-events`（服务端窗口最近 1000 条，
  默认 50/页、单页上限 200）、`GET /api/packets`（`offset`）、`GET /api/audit`（`limit ≤ 1000`）。
  `GET /api/metrics/series` 按时长自动降采样（24h → 720 点 / 120s 粒度），所有 JSON/文本响应
  支持 gzip。`/api/map-usage` 单表采样遍历上限 20000 条（`entries == sampled_cap` 时真实值可能更大，
  控制台显示 `20000+`），表项水位 ≥80% 时内置 webhook/邮件告警（30 分钟冷却）。
  时序点内部只保留 Top 20 攻击源 / Top 10 端口，`/api/metrics/attacker-series` 因此仅 Top 20 有曲线。
  浏览器端累计计数超过 2^53 后显示精度下降（u64 不溢出，见 `docs/capacity-planning.md` 7.8）。

---

## 11. 常用文档索引

| 文档 | 内容 |
|---|---|
| `README.md` / `README_EN.md` | 项目简介、快速开始、功能列表 |
| `docs/architecture.md` | 系统架构、数据包旅程、BPF Maps |
| `docs/capability-boundaries.md` | 能力边界与不承诺项（现象/原因/缓解/现状） |
| `docs/capacity-planning.md` | 容量规划：实测 CPU/内存、推荐规格、估算公式、map 内存与调优 |
| `docs/deployment.md` | 二进制、systemd、容器、K8s、Hub 部署 |
| `docs/operations.md` | 日常运维、升级回滚、认证、审计链、map 告警、故障排查 |
| `docs/dev-linux.md` | 开发环境、依赖安装、本地构建测试 |
| `docs/api.md` | REST API 完整端点与认证说明 |
| `docs/benchmark.md` | 基准测试方法与示例报告 |

---

## 12. 修改本文件后的检查清单

当你新增/修改了以下内容时，请同步更新本文件：

- [x] 新增 Crate、模块或二进制。
- [x] 新增 CLI 子命令或配置段。
- [ ] 改变构建命令、目标平台或发布产物。
- [x] 改变测试方式（新增集成测试脚本、CI 步骤；见 `tests/README.md`）。
- [ ] 改变安全模型（认证方式、capability、持久化路径）。
- [ ] 改变部署方式（systemd、Docker、Hub）。

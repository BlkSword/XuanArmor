# Changelog

## Unreleased — Hub 控制台补完（规则包 / 详情抽屉 / 审计链）

- **新增「规则包」面板**：展示 Hub 当前下发的静态规则（端口 ACL / L7 指纹 / 防护项目条数与更新时间），
  「查看 JSON」打开原样内容并支持一键复制。此前 `GET /api/v1/rules` 有接口但控制台完全没有入口。
- **详情抽屉（`drawer`）**：节点行、策略行、审计链 KPI 都可点开右侧抽屉——分别显示
  节点心跳详情、策略全字段（IP/地址族/原因/命中/信誉/来源节点/首次与最近时间/TTL）、
  审计链状态（是否启用/文件路径/已校验条数/首个异常 seq）。Esc 关闭，键盘可达，支持复制。
- 节点与策略行增加 `cursor:pointer` 与 `data-*` 标记；节点表点击不再"看起来能点但没反应"。
- 修正新面板对 Hub 侧格式化辅助函数的引用（`absTime`/`relTime`），并让规则包格子对齐
  `RuleBundle` 的真实字段（该结构不含黑名单/白名单）。

## Unreleased — 审计默认开启 + 审计页状态可见

- **文件审计默认开启**（`[audit].enabled = true`）：此前默认关闭，生产机上「校验审计链」只会提示
  「文件审计未启用」，操作审计只存在内存、重启即丢。现在默认落 JSON Lines 并维护哈希链；
  文件不可写时自动回退内存后端并告警，不影响启动。示例配置同步更新。
- **审计页状态可见**：页头显示「文件审计已启用 / 未启用」标签，未启用时页面顶部常驻可操作提示
  （配置文件路径 + 需要重启 + 默认值说明），不再需要点「校验审计链」才知道后端没开。

## Unreleased — 生产实测问题修复（归因 / 自锁 / 计数连续 / 链路可见性）

> 来源：2026-12-05 生产机全模块攻击测试（6 轮 TCP 攻击，峰值 22k pps、290 万包）。

- **攻击归因不再被黑名单吞掉**：`DropEvent` 新增 `origin_rule`。黑名单命中时，
  事件里的规则字段回退到**该条目的原始封禁原因**（自适应 / 速率限制 / SYN Flood …），
  并附带 `blocked=true`。此前一次 SYN Flood 后所有事件都显示「黑名单」，
  控制台的攻击类型统计永远只有一种。
- **黑名单事件改为 1/1024 采样上报**：原先黑名单命中**完全不发** RingBuf 事件（防刷爆），
  导致控制台看不到任何被封禁流量；现在采样上报，既保留可观测性又不压垮 RingBuf。
- **控制台端口豁免（防自锁）**：新增 `protect_control_port`（默认开）。目的端口 = `web_port`
  的 TCP 包直接放行，不受黑名单/Flood/限速影响。此前管理员与攻击流量共用出口 IP 时，
  自适应拉黑后连自己的控制台都打不开。豁免包单独计入 `control_plane_passed`。
- **累计计数跨重启连续**：累计计数每 60s 与退出时落盘到 redb（`stats_totals`），
  重启后与本次运行计数相加，看板总量不再归零（升级前后对比不再失真）。
- **链路可见性**：新增 `nic_rx_pps` / `nic_rx_total` / `nic_rx_dropped` / `xdp_unseen`
  （网卡收包 vs XDP 处理）。总览在「网卡收包 ≫ XDP 处理」或「有包没进防护链路」时给出提示，
  避免把上游云清洗当成攻击很弱。
- **配置面加固**：启动时若配置文件权限宽于 0600（含明文 token）自动收紧并告警；
  控制台监听非回环地址时打印暴露面告警。

## Unreleased — 自适应计数纠偏（soft 模式与可配置排除）

- **修复：`block_mode = "soft"` 被自适应架空**。soft 的语义是「超限只丢包、绝不拉黑」，专为 NAT 出口 /
  共享代理设计；但限速丢弃同样会进 RingBuf，用户态自适应会**代替数据面**把黑名单写上，5 分钟后整段出口
  照样被封。现在 soft 模式下 `rate_limit` 与 `port_rate` 的丢弃不参与自适应计数。
- **新增：`[adaptive].ignore_modules`**（v0.5.9）。按规则名排除不参与计数的模块，用于 CDN 回源、NAT 出口、
  工控采集轮询等「正常流量也会被丢」的环境；未知规则名在 `xuanarmor check` / 热更新时直接报错并列出可用值，
  不再静默忽略。控制台「防护模块 › 自适应黑名单」以只读字段展示当前排除清单。
- **重构：计数裁决收敛到 `AdaptiveEngine::should_count()`**。原先排除逻辑硬编码在
  `event_consumer` 的 5 个 `if` 里，新增模块必须同步改两处；现在改为一张位掩码（配置变更时重建，
  事件热路径只读一个原子量），并新增 7 个单元测试覆盖默认排除 / soft 模式 / ignore_modules / 未知 ID。
- **文档纠偏**：`AGENTS.md` 与 `packaging/config.example.toml` 原写「重复触发自动提升封禁时长」，
  实际实现是固定 `block_duration_s`，已改正并补充可用规则名清单。

## 0.5.8 (2026-12-06) — 控制台视觉系统 v4「墨甲」、Hub 控制台与高波动图表

> 本次发布集中在控制台体验：设计系统 v4「墨甲」全站落地、Hub 自带控制台同步改造、高波动图表重做，以及一批交互/语义修复。数据面与控制面 Rust 代码无行为变更（仅版本号）。

### 控制台视觉系统 v4「墨甲」

- **设计系统 v4「墨甲」**：深色优先（默认）+ 浅色「霜甲」；五层墨色表面靠亮度分层，卡片内部不再画线；强调色改用 logo 的刃青，红色只表示「被丢弃的量」。旧的四套色板（teal / lime / mono / classic）移除，改为 主题（深 / 浅 / 跟随系统）+ 密度（标准 / 紧凑）两个开关。
- **总览第一屏改为「盾甲态势」**：一句人话状态 + 入站 / 丢弃 / 拦截率三个大数字 + 流量清洗示意（入站 → 玄甲 → 放行 / 丢弃，带厚随流量变化）；危险等级 ≥ L1 时顶栏出现威胁线。KPI 条、趋势图、原因构成（窗口增量）、TOP 攻击源、防护模块、有效性、表项水位、事件流全部重排。
- **全部 11 个页面与组件改造**：页头 / 工具条 / 批量条 / 表格 / 详情抽屉 / 弹窗 / 命令面板 / Toast / 登录页统一到同一套骨架；状态从「圆点 + 文字」升级为药丸；行内动作悬停显形；空态给下一步动作；攻击事件聚合行的「详情」改为打开 IP 画像抽屉。
- **动效**（零依赖，`prefers-reduced-motion` 下全部关闭）：页面淡入、卡片入场错峰、KPI 数字滚动、条形生长、抽屉 / 弹窗 / Toast 进出场、页签下划线、顶栏滚动阴影、流量示意流动与盾牌脉冲。
- **折线图重做（高波动可读性）**：低流量时 pps 会在 7~10 之间整数抖动，原始 345 个点直接连线时每个点都在反向，屏上是「密集横线」。现在按桶聚合（均值 + 桶内 min/max）、按反向率自适应平滑（最多 3 遍 1-2-1）、再用三次贝塞尔连线；桶内波动画成极淡包络带，真实尖峰不会被平滑掉。Y 轴低量级凑成 4 的倍数刻度（整数刻度、峰值不顶到画布上沿）。工具提示仍显示原始值。
- **修复态势标题误导**：危险等级只对「相对基线的突增」敏感，持续洪水时 EWMA 追上来会让 danger 回落 0，于是 dps 几十万时标题仍显示「流量平稳 / 没有检测到攻击」。现在标题与副标在 `dps ≥ 200` 时显示「正在遭受攻击」，并给出主要拦截原因与丢弃速率（危险等级药丸仍只由 danger_level 决定）。
- **去掉所有「实时」徽标**：总览页头 / 态势卡 / 事件面板 / 攻击事件页 / 侧栏状态卡里的呼吸点「实时」全部移除（保留「连接中断」告警），侧栏状态卡改「在线」，页面副标改为「态势与待办」；列表的 SSE 状态改为「SSE 推送」。
- **Hub 自带控制台同步 v4**：`xuanarmor-hub/src/dashboard.html` / `login.html` 从旧版蓝灰面板改为与主控制台同一套「墨甲」token（暗色默认 + 浅色「霜甲」、四张 KPI、节点与共享策略面板、搜索/原因筛选、自定义解封确认弹窗、审计链状态、5s 自动刷新、Token 只存 sessionStorage），并与主控制台一样零外链、零构建。
- **字体**：内嵌 Geist / Geist Mono（OFL-1.1，latin 子集），中文走系统字体栈；单文件产物约 487KB（gzip 约 185KB）。
- **修复**：file:// 静态预览（mock 数据）下首屏不再空等第一次轮询（空闲时 10s）才出数字。
- **修复**：未登录时不再建立审计 SSE（登录页此前会因 /api/audit/stream 必然 401 而反复重连）；退出登录后停止重试。
- **修复**：登录页不再发业务请求。此前未认证时 `bootstrapAuth` 会先解占位再跳转，导致总览闪挂一帧并发出 7 个必然 401 的请求（stats / series / map-usage / hub / 防护模块 / 攻击事件 / config），加上版本检测与登录页 `/api/config` 预读，登录一次控制台刷 9 条 401。现在轮询、SSE、版本检测、行内刷新都只在认证通过后启动；未认证时先等路由落到登录页再渲染，远程访问的登录页只剩 `/api/auth/check` 那一次预期 401（本机回环才预读节点版本）。`live-check` 也改为按 URL 区分「预期 401」与「意外 4xx/5xx」。
- **顶栏去掉常驻搜索框**：搜索入口收敛到 `⌘K`/Ctrl+K 与 `/`（命令面板不变），顶栏只留环境状态与动作；各列表页工具条里的筛选搜索保留。
- **测试**：新增 `console/scripts/live-check.mjs` / `live-func.mjs`，对已部署实例做登录、逐页布局/对比度、页签、抽屉、命令面板、时间范围、主题密度、CSV 导出与写操作（封禁→解封→审计）验收。本轮最终结果：mock 模式 `wiring` 全绿（含 `no-live-word`）、严格 `data-audit` 179/179；线上 `live-check` 10/10 页 + 页面级接口 22/22、`live-func` 28/28、`data-audit` **783/783 一致**（pageErrors=0，意外 4xx/5xx=0）。
- **README 截图重拍**：在测试机用真实多向量流量（SYN / UDP / ICMP flood，峰值约 27 万 pps）与演示封禁数据重拍 `docs/screenshots/`：总览（攻击中，"正在遭受攻击 / 丢弃 16.9K dps / 丢弃占比 99.8%"）、分析、攻击事件、名单、规则、防护项目、审计、设置、浅色主题、登录页与 Hub 控制台；README / README_EN 的「控制台预览」章节按 v4 IA 重写。
- **部署**：测试机 103.242.14.227 的演示实例已更新到本版本（/srv/xuanarmor/repo，debug 二进制，脚本 /tmp/xuanarmor-demo/demo.toml），系统 systemd 实例仍保持停止。
- **工程**：`scripts/visual-check.mjs`（逐视图布局 / 对比度 / 字号自检 + 截图）、`scripts/inspect.mjs`（组件命中地图 + 亮度地图）；`wiring.mjs` 断言从「默认配色 teal」改为「默认主题 dark + 标准密度」。方案与规范：`design/console-v4/PROPOSAL.md`。

### 事件页分工与聚合增强

- **聚合视图按命中数降序**：攻击量最大的来源排最前（实测 60 → 40 → 16）。
- **聚合视图支持时间窗口**：窗口全部 / 近 15 分钟 / 近 1 小时 / 近 6 小时 / 近 24 小时
  （`GET /api/attack-events?aggregate=true&window_s=N`）。
- **事件页分工**：名单页原「检测事件」改为 **「待封禁」**——只列攻击事件里**尚未进入黑名单**的来源
  （按命中数降序，一键封禁/加白后即消失）；全量分析、时间筛选、批量操作留在「攻击事件」页，两页不再重复。

### 攻击事件聚合与入口收敛

- **攻击事件聚合视图（默认开启）**：同一攻击源反复命中同一规则时，服务端按「源 IP + 规则 + 协议」
  合并成一行，返回 `hits`（命中次数）、`first_seen_ns`（窗口内最早一次）、`dst_ports`（命中端口）。
  每个包一条、把窗口 1000 条刷满的问题解决；关闭开关可逐条查看（保留分页与批量操作）。
  接口：`GET /api/attack-events?aggregate=true`。
- **修复"命中次数恒为 1"**：此前列表读的是 `hits` 字段，但后端事件里根本没有该字段，
  前端回退成 1。现在由服务端聚合提供真实次数（实测 13 / 15 次命中正确显示）。
- **名单页「检测事件」改用服务端聚合**：覆盖整个 1000 条窗口，而不是只聚合当前页 50 条。
- **入口收敛**：移除「防护项目」页顶部重复的行内快速新建，只保留右上角「新增项目」。

### 三态继承 + 全局配置集中

- **模块开关三态继承**：防护项目的模块 chip 现在区分三种状态——**继承态**（虚线圈，显示全局开关的
  实际开/关）、**自定义开**、**自定义关**。点一下继承态 chip 会先把当前全局状态固化成自定义位图再翻转，
  所见即所得；卡片底部提供「恢复继承」清空位图。后端语义不变（`enabled_modules` 为空 = 跟随全局）。
- **全局配置集中**：全局防御模块开关从「编排」页迁到 **设置 › 防护默认值**（新增页签，默认打开），
  与运行参数、通知等全局项同处一处；「编排」页更名为「防护项目」，只负责"哪个入口用哪套策略"。
  旧路径 `/modules` 重定向到 `/settings?tab=guard`。

### IP 组（命名地址集合）

- **新增「IP 组」**：可复用的命名 IP 集合（控制台「名单 › IP 组」增删改）。
  名单与防护项目目标里写 `@组名` 即可引用，应用配置时统一展开成组内 CIDR/IP，
  改一次组内容，所有引用处自动重建（白名单 / 黑名单 / 防护项目三处同步）。
  后端：`GET/POST /api/ip-groups`；组持久化在 redb（`ip_groups` 表），
  配置文件也可用 `[[ip_groups]]` 声明（若配置文件为空则以 redb 为准，避免 reload 清空控制台建的组）。
  引用不存在的组会被拒绝并给出明确错误（不再"静默少写一批地址"）。

### 防护项目：所有目标 + 模块清单纠偏

#### 新增

- **防护项目支持「所有目标」**：`target_ips` 留空（或写 `*` / `any` / `0.0.0.0/0`）表示对**全部入站地址**
  生效，数据面用 `addr=0` 通配键匹配，优先级低于任何精确 IP 的项目。
  为此 `RuntimeConfig` 新增 `project_wildcard` 标志——只有存在通配项目时才多查两档键，
  没有通配项目时热路径与之前完全一致。实测：命中通配项目的包被 DROP（11/26），
  不匹配端口的包正常放行（26/27）。
- **新增项目表单更易用**：目标支持逗号/空格/换行混排粘贴；新增「所有目标」勾选（勾上即禁用输入框）；
  端口提示改为 `* 表示所有端口`；补充 /24 展开成 256 条规则的容量提示。

#### 修复

- **可选模块清单与数据面不一致**：前端把 `syn_proxy` 当作独立模块（实际就是 `syn_flood`），
  还列出了 `adaptive`（数据面无该位、不生效）。现在只列数据面**真正按项目位图过滤**的 7 个模块
  （SYN Flood / UDP Flood / ICMP Flood / 速率限制 / L7 指纹 / GeoIP / 连接跟踪），并带中文名与悬浮说明；
  后端对 `syn_proxy` 做兼容别名，未知模块从「静默忽略」改为打 warn 日志。
- 通配键曾漏写网络字节序（`dport` 未 `.to_be()`），导致查表永不命中；已修并加对照验证。
- 项目列表的模块名改为中文展示。

### 安全审计修复（C-1 / H-1 / M-1 / M-2 / M-3）

> 来源：2026-12-03 全量安全测评（代码审计 + 测试机实证 PoC）。

#### 安全

- **C-1 反向代理部署下完全绕过认证**：回环免认证豁免原本只看"对端是否 127.0.0.1 + 有无代理头"。
  nginx 默认不设置 `X-Forwarded-For`，于是所有外网访客在守护进程看来都来自本机 → 无需任何凭据即 admin。
  现在额外要求 **Host 头也是回环地址**（真实 CLI 访问 `127.0.0.1:8720`，反代保留原 Host），
  并新增 `trust_loopback` 配置项（默认 true，可设 false 完全关闭豁免），启动时对非回环监听打印告警。
  实证：`Host: console.example.com` 无 token → 由 200 变为 **401**；`Host: 127.0.0.1` 仍 200（CLI 不受影响）。
- **H-1 operator 可提权为 admin 并顶掉管理员**：`POST /api/auth/reset-token` 无角色校验，
  任意已认证写角色（含 operator）调用即可拿到新 admin token，并把真管理员踢下线（同时写回 config.toml）。
  现要求 **admin 角色**，审计记录真实 actor 与角色。
- **M-1 `/api/policy/apply` 接受 `api_tokens`**：持 `policy` 作用域的 operator 可下发认证 Token。
  当前运行时不会重载认证表（未被利用），但属于提权地雷；现仅 admin 可提交，否则 403。
- **M-2 operator 可远程关闭防护**：`PATCH /api/config` 无角色限制，operator 能把 SYN Proxy / GeoIP /
  全局限速等模块关掉。现在凡"削弱类"改动（关闭模块、放宽阈值超过 20000、改 soft/pass）仅 admin 可提交；
  审计 actor 从写死的 `api` 改为真实 `api:<token 名称>`。
- **M-3 登录/API 限流可被伪造 XFF 绕过**：限流键取自 `X-Forwarded-For`，攻击者每次换一个值即可无限尝试
  （实证：换 XFF 连续 7 次失败从不锁定）。现在登录采用**双层限流**——客户端层（直连用真实 IP，
  反代用 XFF）严格 5 次锁定，另加对端 socket IP 兜底（30 次/5 分钟），伪造 XFF 也无法无限爆破；
  API 限流改用真实连接地址。
- **Token 长度 12 → 16 位（48 → 64 bit）**：配合上述限流修复，提升爆破余量，仍可手工输入。


## 0.5.7 — 轮询成本优化（增量时序 + 自适应频率）

### 变更

- **时序曲线改为增量拉取**：`GET /api/metrics/series` 新增 `since_ns` 参数，只返回比它更新的点，
  且增量模式不降采样。控制台此前每轮把整个窗口重发一遍（1h 窗口 138 KB / gzip 4 KB，
  其中新增只有 1 个点，**97% 是重复流量**）；现在只传新点并拼接到已有序列上。
  窗口切换、降采样窗口、断档超过 2 分钟时自动退回整窗拉取，保证曲线不会拼错。
- **轮询间隔自适应**：固定 3s 改为按状态分档 —— 正在被攻击（danger>0 或 dps≥200）1.5s、
  有流量 3s、空闲 10s；页面切到后台时完全停止轮询，回到前台立即刷新一次再恢复。

### PORT_RATE_MAP 噪声修复与设置页分段

### 变更

- **读接口加短缓存，切页不再重复拉数据**：每个视图在 `onMounted` 里各自请求，而路由切换会重建
  组件，所以「总览 ↔ 攻击事件」来回点会把整页接口重新打一遍。现在 `fetchOrNull` 带 5s TTL +
  并发去重（同一路径的并发请求合并），配置类接口给更长 TTL（config/protection-modules/whitelist/
  threat-intel 30s、map-usage 10s、version/check 60s）。写操作与登录/登出会整体失效缓存，
  全局 3s 轮询与手动刷新走 `fresh` 绕过缓存，实时性不受影响。
  实测：回切到已看过的页面 **0 请求**；轮询仍按 3s 正常刷新。
- **设置页按主题分段**：原先 9 个面板堆在一页，滚到底才能找到外观/令牌；现在拆成 5 个页签 ——
  「运行参数」（访问控制与分片、包日志）、「访问与令牌」（会话凭据、只读令牌、API Token）、
  「告警通知」（阈值、SMTP、危险信号、投递记录）、「外观」（主题/配色）、「实例信息」（只读）。
  当前页签写进 URL（`?tab=notice`），刷新和分享都保持；右上角保存按钮跟随页签切换（保存运行参数 / 保存通知配置）。

### 修复

- **端口聚合限速把客户端临时端口也计入，撑爆 4096 条的表**：`check_port_rate` 对每个 TCP/UDP 包
  都建 `(proto, dport)` 条目，而本机出站连接的回包目的端口是临时端口（32768–60999）——
  生产机实测 **4007/4096 = 97.8%**，但 `port_rate_blocked` 只有 58 次，说明表里几乎全是
  无意义的一次性条目。危害是 LRU 抖动：真正在被攻击的服务端口可能被这些噪声条目挤出，
  让"防伪造源洪水"的兜底能力被悄悄削弱。
  - 新增 `[port_rate_limit] ignore_ephemeral = true`（默认开）：目的端口 ≥ 32768 不建条目；
  - 判定逻辑放进 `xuanarmor-common::pure::port_rate_countable`，用户态可直接单测；
  - 服务若监听在高位端口，可置 `ignore_ephemeral = false` 恢复旧行为。

## 0.5.6 (2026-11-29) — 数据面计数守恒与链路中断可见性

### 修复

- **通过/丢弃之和永远对不上总包数**（数据面计数缺陷）：SYN Cookie 挑战应答走 `XDP_TX`，
  既不计 `total_passed` 也不计 `total_dropped`，在开启 SYN Proxy 的机器上能凭空"吞掉"几十万包
  （实测生产机 551,007 总包只对上 318,713 个）。现在：
  - `GlobalStats` 新增 `xdp_tx_challenged`，挑战应答单独计数；
  - `total_packets` 移到 XDP 入口第一行，非 IP / 解析失败 / 配置缺失等早退路径也计入 `total_passed`；
  - `/api/stats` 暴露该字段，恒等式固定为 **total = passed + dropped + xdp_tx_challenged**。
  lab 实测：1,597,749 = 2,050 + 1,595,695 + 4，差 0。
- **XDP 状态重复显示**：右上角顶栏和左下角侧边栏都在显示 `● XDP generic`，现在只保留侧边栏脚注；
  顶栏位置留给「连接中断 · 数据 Ns 前」这类真正需要立即注意的告警。
- **链路中断时控制台把"连不上"显示成"全是 0"**：`fetchOrNull` 在 auto 模式下吞掉网络错误并返回
  空数据，刷新时把整个 store 覆盖成空统计，用户无法区分"没流量"和"没连上"。现在：
  - 成功连通过一次后（粘性 `connectedOnce`），后续失败一律抛出，页面保留最后一次有效数据；
  - 顶栏显示 **「连接中断 · 数据 Ns 前」**（替代 XDP 状态位），恢复后自动消失；
  - 实测：断链 6s 后横幅出现、恢复后清除，`pageErrors: 0`。

## 0.5.5 (2026-11-29) — 控制台信息架构 v3、回看分析、自更新与审阅缺陷修复

### 新增

- **控制台按任务重新分组**：导航从「监控 / 防护 / 策略 / 系统」改为「指挥 / 调查 / 拦截 / 平台」，
  12 个页面收敛为 10 个（新增「分析」，合并出「名单 / 规则 / 编排」），旧路径
  `/access`、`/geoip`、`/l7`、`/modules`、`/projects`、`/hub` 全部重定向。页面骨架统一为
  「标签页 + 工具条 + 批量条 + 表格 + 详情面板」。
- **分析页（回看）**：短窗口（15m/1h/6h/24h）走 10s 采样，长窗口（7d/30d）走新增的
  `GET /api/metrics/rollup?hours=` 小时桶；拦截原因按「区间增量占比」呈现，附窗口合计、
  事件来源/命中规则/被攻击端口与 CSV 导出。
- **时序指标补齐**：`MetricPoint` 增加 `port_rate_blocked`、`fragment_blocked`、
  `conn_track_blocked`、`tcp_rst_sent` 与四个信任分瞬时值，并在 `TimeSeriesWindow` 内新增
  保留 30 天的小时 rollup 环。
- **威胁情报 feed 列表**：新增 `GET /api/threat-intel`，返回配置里的 feed 与进程内最近同步状态
  （时间、新增数、跳过数、错误），名单页新增「情报源」标签页与「同步全部」。
- **全局交互**：时间范围统一由 `stores/app` 持有并写进 URL（`?range=6h`）；`g` 前缀跳页；
  ⌘K 支持 IP 直达（详情抽屉 / 封禁 1 小时 / 在事件里筛选）与当前 TOP 攻击源；攻击事件页支持
  `j/k/x/b/Enter` 与 `?ip=` 深链；设置页新增「外观」（主题 + 4 套配色）。
- **配色与动效**：默认切到冷灰 + 电光青（另有深色酸绿、石墨单色、经典蓝可切），动效全部手写零依赖
  （KPI 数字滚动、面板入场、主按钮扫光），并在 `prefers-reduced-motion` 下关闭。

- **`xuanarmor upgrade` 可以自己查版本并下载了**（v0.5.5）：省略 `--binary` 时自动查询 GitHub
  最新 Release、按 musl→gnu 选资产、校验 SHA256SUMS（缺失时告警而不是静默安装），再走原有的
  备份 → 停服 → 安装 → 健康检查 → 失败回滚流程；支持 `XUANARMOR_GH_PROXY` 走加速站。
  此前该命令完全不联网，不带 `--binary` 只会报「新二进制不存在」，用户会误以为「没有更新」。

### 修复

- **安装脚本在下载前就停服**（2026-11-29 线上事故）：下载卡住时机器会长时间处于无防护状态。
  现在改为「先下载并校验，二进制就绪后才停服」，并加 EXIT trap——若脚本中途失败且服务未运行，
  自动把旧版本拉起来。
- **分析页切时间段看起来没反应**：图表原先按「有数据的点」自适应，实例刚起时 1h/6h/24h 拿到的
  都是同一批点。现在按**请求窗口固定分 120 桶**（空档留白），横轴随窗口真正变化，并在标题行显示
  「实际覆盖 N 分钟/小时」，避免把「窗口比数据长」误读成「没有数据」。
- **Y 轴上限把数据压扁**：`LineChart` 原先取 `ceil(peak/mag/4)*mag*4`，100% 的拦截率只画到四分之一高度；
  改为按 1/2/5×10^k 取整，百分比图固定 0–100。
- **图表过高、一屏看不全**：主图 220→150、拦截率 140→104、原因构成 200→120，拦截率与窗口原因合计改为左右并排。
- **新增/编辑防护项目完全不落库**：弹窗只弹 toast；现在组装 `ProtectionProject` 后合并保存，
  并按**原名称**定位条目，改名不再留下旧条目（重名在入口拒绝）。
- **防护项目启停开关无效**：后端结构本就缺 `enabled` 字段，前端传了也被 serde 丢弃；
  现在补字段，停用项目只保留配置、不写入数据面 map。
- **端口 ACL 弹窗是空壳**且无调用方、节点页「详情」是无 `@click` 的死按钮：前者删除，后者换成复制地址。
- **切换页面后对象抽屉不关闭**，会盖住新页面的工具条。
- **LineChart 空序列产生 `L…Z` 非法路径**，导致面积图整条丢失。
- **clippy `-D warnings` 失败**：移除 `xuanarmor` 中未使用的 `time` 依赖（`Cargo.lock` 同步）。

- **小时 rollup 落盘**：新增 redb 表 `rollups`（键为 wall-clock 小时），启动时恢复、每 60 秒增量写入
  并清理 30 天前数据，7 天/30 天回看在重启后仍连续。此前 rollup 只在内存，进程一重启历史即清零。
  为此把桶的键从单调时钟改为 wall-clock（`time::wall_secs`），否则跨重启/改时钟后时间轴会错位。

### 测试

- `console/scripts/wiring.mjs` 扩到 **33 项断言**（新 IA 页面、页签、深链、抽屉、配色、rollup、
  情报源、默认色板），并在测试机上跑通：`ok: true`、`pageErrors: 0`。
- 新增 `test_validate_projects_rejects_duplicate_names`；全量 `cargo fmt/clippy/test` 与 eBPF 构建通过。

### 2026-11 审阅缺陷修复（P0 / P1 / P2）

> 来源：2026-11-26 全量代码审阅（docs/review-issues-2026-11.md）。
> 本版集中修复 P0/P1/P2 共 20 项缺陷，并补齐 CI 集成测试与发布前测试门禁。

#### 修复 — P0（数据面 / 认证）

- **TCP 端口聚合限速在默认配置下对 SYN 不可达**（P0-1）：IPv4 + SYN Proxy 开启时，
  check_tcp_drop 的 SYN Proxy 分支无论是否挑战都会直接返回，位于其后的端口聚合限速
  永远执行不到。而伪造随机源的 SYN（每源都低于挑战阈值）恰好只能靠端口维度兜底，
  v0.5.0 宣称的「唯一兜底」实际失效。现在端口限速检查前移到 SYN Proxy 分支之前，
  覆盖全部 TCP；v050_features_test.sh 用例 6 恢复有效。
- **控制台「重置令牌」是纯前端伪造**（P0-2）：旧实现本地生成随机串并提示「已重置」，
  既没调用 POST /api/auth/reset-token，还把本地令牌改成无效值导致后续 401。
  现在调用真实 API（轮换 + 写回 config.toml + 刷新 HttpOnly Cookie），
  确认弹窗说明影响面，明文令牌不再下发浏览器。
- **前端明文 Bearer 覆盖 HttpOnly Cookie**（P0-3）：登录后把明文令牌留在内存并随请求发送
  Authorization: Bearer，后端 header 优先，HttpOnly 防护被前端自己绕过。
  浏览器侧现在只依赖 Cookie：删除内存令牌与 Authorization 注入，登录成功后清空输入框。
  CLI/TUI/Hub 的 Bearer 认证不受影响。

#### 修复 — P1（Hub / CI / 测试可信度）

- **Hub 限流按可伪造的 node_name 分桶**（P1-4）：master Token 下换名字即可拿新桶，
  且桶表只增不减。现在按认证身份分桶（节点 Token 用节点名；master Token 用源 IP，
  仅直连回环时采信转发头），并加入空闲淘汰（10 分钟）与容量上限（65536），附 7 个单测。
- **Hub 无审计落盘**（P1-5）：新增 xuanarmor-hub/src/audit.rs（JSON Lines + SHA-256 哈希链，
  重启续链），记录策略推送/删除、规则包读写与失败原因；新增 GET /api/v1/audit/verify；
  --audit-log / --no-audit 控制。
- **Hub 无 /health**（P1-6）：新增免认证 GET /health（status/service/version/uptime_s）。
- **CI 只跑 2/10 集成脚本**（P1-7）：新增 integration-extended job，串行覆盖
  api_control / blacklist_reason / v050_features / xdp_state / upgrade / full_attack /
  hub_node / stress_local；脚本索引见 tests/README.md。
- **eBPF 侧 0 单测 + 假集成测试**（P1-8）：把端口聚合限速的固定窗口步进抽到
  xuanarmor-common::pure::fixed_window_step 并补 5 个单元测试；删除不属于任何 crate、
  cargo test 从未编译的 tests/integration_tests.rs 占位。
- **netns_test.sh 清理写在 cleanup 之外**（P1-9）：pinned XDP link 的 rm 移入 cleanup()，
  EXIT trap 现在会真正摘除 pin，避免上一轮测试的 link 残留影响下一轮。
- **11 处 wait_ready || true 吞掉启动失败**（P1-10）：改为 require_ready，就绪失败立即终止。
- **恒真断言**（P1-11）：hub_node_test.sh H8 三处 || true 改为真实失败；
  stress_local.sh 的控制面可用性检查不再硬编码 1。
- **remote/console_verify.sh 断言已删除的资源**（P1-12）：按 v0.4.7+ 单文件控制台架构重写
  （HTML 文档/品牌/无占位符/bundle 内联/无 /static 残留/认证与 metrics）。
- **release.yml 无测试门禁**（P1-13）：发布前强制 fmt / clippy / 单测 / 控制台构建一致性 /
  netns 集成测试；工具链与 ci.yml 对齐（固定 nightly）；补齐 libelf-dev 与 musl 链接器软链。

#### 修复 — P2（工程债 / 前端 / 文档）

- **文档版本漂移**（P2-14）：ROADMAP 版本与焦点、capability/capacity 版本行、
  README/AGENTS 控制台体积（271KB / gzip 91KB）、benchmark 单测数量（90 项）已同步。
- **config.example.toml 自相矛盾**（P2-15）：syn_proxy 注释不再写「默认关闭」，
  与代码默认值 true 及 enabled = true 一致，并说明何时应显式关闭。
- **无全局 API 限流**（P2-17）：新增按源 IP 的令牌桶中间件（默认 200 req/s、突发 400，
  超限 429 + Retry-After），可用 XUANARMOR_API_RATE_LIMIT 调整或关闭；附 5 个单测。
- **前端可访问性与类型**（P2-18 / FE-3 / FE-4）：
  - IP 单元格由 span@click 改为原生 button（新组件 IpLink.vue），顶栏搜索/升级提示改为按钮，
    Toast 增加 role=status / aria-live，命令面板补齐 combobox/listbox/option 语义；
  - ModalDialog 增加 role=dialog / aria-modal / Tab 焦点陷阱 / Esc 关闭 / 焦点归还，
    关闭时 inert + aria-hidden；新增 prefers-reduced-motion 支持；
  - 消除 57 处 any（client.ts 归一化改为 unknown + 收窄助手，新增 12 个 DTO）。
- **脚本重复**（P2-19）：install-cn.sh 改为设置 XUANARMOR_GH_PROXY 后转调 install.sh；
  发布脚本只保留 publish-release.py（与 build-release/release.yml 资产一致，上传前校验
  SHA256SUMS）；uninstall.sh 重写为 --purge/--yes，卸载前 detach pinned XDP、
  清理 Hub 单元与数据目录。
- **零断言 debug 脚本**（P2-20）：删除 10 个 tests/debug_*.sh 与
  tests/remote/{api_verify,h3_debug}.sh（场景已由 netns/api_control 覆盖），
  tests/README.md 给出替代排障手段。

- **`v050_features_test.sh` 用例 4/5 未隔离自适应引擎**：`[adaptive]` 默认开启，
  会对"重复攻击"独立拉黑，导致 soft 模式用例误报 `blacklist=1`。已在两个用例中显式
  `enabled = false`，让断言只反映 `[rate_limit].block_mode` 本身。

#### 变更 — 升级注意

- **Cargo.lock 重新生成**：仓库锁文件仍停留在 v0.4.7，缺少 v0.5.x 新增依赖
  （sha2/lettre/flate2 等），远端构建会隐式改写。本版提交完整锁文件。
- xuanarmor 新增环境变量 XUANARMOR_API_RATE_LIMIT（req/s，0 关闭）。
- xuanarmor-hub 新增 --audit-log（默认 /var/lib/xuanarmor-hub/audit.log）与 --no-audit；
  新增 GET /health、GET /api/v1/audit/verify。
- 控制台不再发送 Authorization 头：仅使用登录后下发的 HttpOnly Cookie。
  直接用 curl/脚本访问 API 时仍按原方式携带 Bearer。
- 全局 API 限流默认开启：高频脚本需设置 XUANARMOR_API_RATE_LIMIT 或降低请求速率。

#### 验证（2026-11-28，Linux 测试机 Ubuntu 24.04 / 内核 6.8 / 8 vCPU）

构建与静态检查：

- eBPF release 构建（`nightly-2026-07-31` + bpf-linker 0.10.4）通过；eBPF clippy `-D warnings` 通过。
- 用户态 musl release 与 Hub release 构建通过；`cargo clippy --workspace --exclude xuanarmor-ebpf -- -D warnings` 通过。
- `cargo fmt --check` 通过；单元测试 **90 项全部通过**（节点 38 / common 34 / hub 18）。
- 控制台 `vue-tsc --noEmit && vite build` 通过（271KB / gzip 91KB），
  `console/dist/index.html` 与 `xuanarmor/web/app.html` 字节一致；
  mockapi + Playwright 的 16 项 wiring 检查全部通过、无页面错误。

集成脚本（`SKIP_BUILD=1`，veth 场景强制 SKB 模式）：

| 脚本 | 结果 |
|---|---|
| `netns_test.sh` | 通过（Phase 1+2+3 全部） |
| `v050_features_test.sh` | 通过（**用例 6 端口限速 `port_rate_blocked=988567`、黑名单 0**，验证 P0-1） |
| `api_control_test.sh` | 通过（PASS=62 / FAIL=0） |
| `syn_proxy_options_test.sh` | 通过 |
| `blacklist_reason_test.sh` | 通过 |
| `xdp_state_test.sh` | 通过 |
| `upgrade_test.sh` | 通过 |
| `hub_node_test.sh` | 通过 |
| `full_attack_test.sh` | 通过 |
| `stress_local.sh`（DURATION=30） | 通过 |

补充运行时验证（脚本之外手工执行）：

- Hub `GET /health` 免认证返回 200：`{"service":"xuanarmor-hub","status":"ok","version":"0.5.4","uptime_s":1}`；
- `GET /api/v1/rules` 触发落盘后，`GET /api/v1/audit/verify` 返回
  `{"ok":true,"enabled":true,"checked":1,"first_bad_seq":null}`；
- 重写后的 `tests/remote/console_verify.sh` 在测试机 **16/16 通过**（内嵌控制台、认证、
  metrics、单文件 bundle、404、`reset-token` 的 Set-Cookie、事件时间戳为 wall-clock）；
- 节点 `XUANARMOR_API_RATE_LIMIT=5` 时连续 40 次 `/api/stats`：**11×200 + 29×429**
  （全局 API 限流按预期生效，且 `/ready` 不受影响）。

> 重构后（control_maps / node_stats 拆分）复跑了 clippy、90 项单测、netns/v050/api_control/hub_node，
> 以及其余 6 个脚本，全部通过。

#### 附带改进

- **`xuanarmor-common` feature 拆分**：新增 `serde` feature（仅 serde 派生），
  Hub 改用它后不再编译 aya —— Hub 可在 Windows/轻量 CI 上直接 `cargo check` / `cargo test`，
  本轮正是借此发现并修复了 `get_rules` 审计里 `Option<RuleBundle>::len()` 的编译错误。
- 修复 `[profile]` 警告来源说明：`xuanarmor-ebpf/Cargo.toml` 中的 profile 段会被忽略（既有行为，未改动）。

#### 附带改进（工具链）

- **`.sync_remote.py` 修复**：显式密码优先（此前只要本机有 `~/.ssh/id_ed25519` 就不会读
  `.remote_pass`，在只开 password 认证的测试机上必然失败）；递归创建远端目录
  （首次同步到空机器时 `console/src/api` 等深层路径会直接失败）；排除
  `node_modules`/本地 `dist`/`design`（否则 SFTP 要传 3000+ 文件、130MB）；非交互环境
  不再调用 `getpass` 导致挂起。

#### 重构 — P2-16 上帝对象拆分

- `web.rs` 2451 → **1947 行**：
  - 请求日志 / 请求体上限 / gzip / 安全响应头 / 统一错误类型 → `http_layers.rs`（214 行）；
  - `/api/stats` 快照与 Prometheus 渲染 → `node_stats.rs`（332 行）。
- `control.rs` 2056 → **1455 行**：L7 指纹 / 防护项目 / 端口 ACL / 白名单 / 黑名单 /
  GeoIP 的 BPF map 同步函数 → `control_maps.rs`（624 行）。
- 拆分后远程复跑 clippy、90 项单测、netns/v050/api_control/hub_node 及其余集成脚本，全部通过。
- 说明：这不是"拆完就完"的一次性工作——后续还可以按 handler 领域继续拆 web.rs，
  但本轮已把与业务无关的通用层、统计渲染与 map 同步移出，两个文件都降到可维护规模。

## 0.5.4 (2026-11-15) — 控制台大数据量治理、内核调优与安装体验

> 大规模攻击（黑名单逼近 10 万条、24h 趋势窗口、事件/审计列表）下控制台不再卡死；
> REST API 有新增分页参数与响应字段（向后兼容：旧字段保留）。

### 新增

- **JSON 响应 gzip 压缩**：`/api/*` 与 `/metrics` 在客户端 `Accept-Encoding: gzip` 时压缩
  （此前只有控制台 HTML 压缩）。24h 趋势图响应从约 2.5 MB 降到约 200–300 KB。
- **趋势图服务端降采样**：`GET /api/metrics/series` 按 `duration_s` 自动降采样
  （15m 保持 10s 粒度、1h 360 点、24h 720 点即 120s 粒度），可用 `points=` 覆盖；
  响应新增 `points` / `downsampled`。
- **服务端分页与过滤**：
  - `GET /api/blacklist`：`limit`（默认 200、上限 2000）/`offset`/`q`/`reason`/`origin`，
    响应新增 `total`。此前全量返回，10 万条时约 14 MB JSON + 前端 10 万行 DOM。
  - `GET /api/attack-events`：`limit`（默认 50、上限 200）/`offset`/`q`/`protocol`，
    响应新增 `total` / `window` / `truncated` 与稳定 `seq`。
  - `GET /api/packets`：新增 `offset` 与 `total`。
  - `GET /api/audit`：`limit` 收紧到 1..=1000，新增 `actor`，`filter` 覆盖来源 IP。
- **map 水位告警**：表项使用率 ≥ 80% 时按 30 分钟冷却通过 `alert_webhook_url` 与
  通知通道（邮件）告警，与 DPS 告警互不抑制。
- 控制台「访问控制 / 攻击事件 / 审计日志 / 包日志」四页改为服务端分页；
  审计页消费 `/api/audit/stream` SSE 并提示新记录；表项水位显示采样上限（`20000+`）。

### 变更

- 时序点内部只保留 Top 20 攻击源 / Top 10 被攻击端口，抑制「8640 点 × 256 条」带来的
  内存与 redb 写入放大；`/api/metrics/attacker-series` 因此仅 Top 20 攻击源有非零曲线。
- 控制台攻击事件表移除「目的 IP / 包长」列：数据面 `DropEvent` 并不包含这两个字段，
  旧展示值来自前端兜底，属于失真。

### 修复

- 攻击事件页「共 N 条采样记录」不再把已拉取条数当总数（真实窗口为最近 1000 条）。
- 审计页 SSE 连接建立后未消费消息，实时推送标记名不副实。
- 长时间停留在 24h 视图时每 3 秒拉取全量时序导致的浏览器卡顿与内网带宽占用。
- `/api/audit` 的 `limit` 未做上限约束（此前可一次拉满 1 万条）。
- `/api/packets` 的 `action` 语义前后端不一致（数据面 0/1 vs 前端 1/2）：PASS 记录被显示为
  DROP，服务端过滤方向相反；现统一为 **1=DROP / 2=PASS**（含 `/api/ip-detail` 统计）。
- `/api/attack-events` 的 `truncated` 在 `offset > 0` 时恒为 `true`。
- 黑名单分页每翻一页都为全表构造 JSON；改为轻量行过滤排序、只为当前页构造 JSON。
- 包日志 offset 翻页在环形缓冲持续写入时重复/漏条；新增 `before_ns` 游标，控制台改用游标翻页。
- map 水位告警对大容量 map 永不触发（`entries` 被采样上限截断后比例达不到 80%）；
  达到采样上限时也告警。
- 审计 SSE 断线后不再重连；改为 3s→30s 指数退避重连。
- **systemd 下 `reset-token` 无法写回配置**：`ProtectSystem=strict` 使 `/etc` 只读，
  重置后日志告警 "Read-only file system"，重启回退旧 Token。已把 `/etc/xuanarmor`
  加入 `ReadWritePaths`（仅该目录，不放开整个 `/etc`）。
- Dockerfile 仍引用旧名 `eshield` 与旧版 bpf-linker 资产（`.tar.gz`），镜像无法构建；已修复。

### 新增（内核收包调优）

- **`xuanarmor tune`**：按当前 XDP 挂载模式自动选择调优策略——
  - `generic`（SKB 模式）：RPS 把每个 RX 队列的软中断分摊到全部在线 CPU、RFS 流表
    （`rps_flow_cnt` + `net.core.rps_sock_flow_entries`）、NAPI 预算与 backlog；
  - `native`（DRV 模式）：网卡 RX 队列中断亲和性（按队列轮转绑核）、NAPI 预算与 backlog。
  - 支持 `--dry-run`（只打印计划）、`--revert`（按状态文件完整还原）、`--json`；
    原值写入 `<store_path 目录>/tune-state.json`。调优为运行期设置，重启后失效。

### 新增（安装与运维体验）

- **安装脚本主动检测 XDP 模式**：安装前读取 `ethtool -i/-k` 与 `numrxqueues`，判断该网卡
  能否 native；`rx-gro-hw` 带 `[fixed]` 时明确提示"只能 generic（性能约为 native 的 1/3）"
  并给出换实例 / `xuanarmor tune` 建议。安装后从 journald 读取实际挂载模式再次确认。
- **`xuanarmor tune`**：按 XDP 模式自动调优内核收包参数——generic 用 RPS/RFS + NAPI 预算，
  native 用网卡中断亲和性 + NAPI 预算；支持 `--dry-run` / `--revert` / `--json`，
  原值写入 `<store_path 目录>/tune-state.json`。实测单队列 generic 机器 +14.4% dropped pps。

### 变更（Token 长度）

- 控制台 Token 从 64 位十六进制缩短为 **12 位**（48 bit 熵），便于人工抄录；
  配合登录限流（5 次失败锁定 5 分钟）与内网/本机暴露面，暴力枚举不可行。
  已有 Token 不受影响（长度不校验），仅新生成/重置的 Token 为 12 位。

### 变更（安全加固）

- 安全响应头新增 `Content-Security-Policy`（控制台为单文件内联资源，仅放开 inline），
  `/api/*` 响应统一 `Cache-Control: no-store`。
- 请求体 1 MiB 上限对 chunked 请求同样生效（Router `DefaultBodyLimit`，此前中间件只看
  `Content-Length`）。
- 幂等缓存上限 1024 条、登录限流记录上限 4096 个 IP，避免长期运行下内存无界增长。

### 已知边界

- 浏览器控制台用 JS `Number` 解析累计计数，超过 `2^53` 后显示精度下降（100 万 pps 约 285 年
  才达到；u64 本身不会溢出）。详见 [docs/capacity-planning.md](docs/capacity-planning.md) 第 7.8 节。

## 0.5.3 (2026-11-08) — 告警通知、Token 管理与控制台完善

### 新增

- **邮件告警通知（SMTP）**：系统设置中可配置 SMTP 服务器、端口、账号、发件人与收件人，
  支持 STARTTLS / SSL / 明文三种传输方式；DROP 速率超过阈值时按冷却时间发送邮件。
  支持测试发送与最近投递记录查询（`/api/notify`、`/api/notify/test`、`/api/notify/deliveries`）。
- 控制台「系统设置」新增 **API Token 管理**：查看 Token 列表、创建运行时 Token（密钥仅显示一次）、
  吊销；运行时 Token 持久化到数据目录 `api_tokens.json`（0600），服务重启后仍有效。
- **版本检测**：周期性查询最新 Release，发现新版本时控制台右上角显示“可升级”红点；
  提供 `GET /api/version/check` 接口。
- **XDP 状态提示**：右上角展示 XDP 挂载模式；未挂载或状态未知时给出排查建议
  （网卡名、generic 模式、BTF/权限、日志位置）。

### 变更

- 模块启停开关统一放在「防护模块」页面（每模块一个开关）；系统设置不再重复提供。
- 版本号与 XDP 挂载状态移至侧边栏左下角；移除顶栏「实时」状态。
- 默认开启低成本模块：TCP RST、L7 指纹扫描（无模式时零开销）、自适应封禁、SYN Cookie。
- 控制台启用新版 SVG 图形标（六边形装甲 + 交错 X 刀锋）。
- 性能优化：数据面按需调用模块（空表/未启用直接跳过）；包日志采样参数缓存在包上下文，
  避免 DROP 热路径重复读取 CONFIG map。

- SYN Flood 防护（含 SYN Cookie）**默认开启**，界面与文档不再标注“实验特性”。
- **默认开启 UDP Flood / ICMP Flood 防护**。
- 切换时间范围时图表立即响应并带过渡动画。
- 移除控制台模块卡片上重复的启用开关；移除左下角重复的 XDP 状态。

### 修复

- 安装模板中 `[syn_proxy]` 段落位置与默认值修正。

### 上游编排 API（随 0.5.3 发布）

#### 新增

- 多 Token 与角色/作用域：`[[api_tokens]]`（name/token/role/scopes），
  角色 `admin` / `operator` / `readonly`；兼容 `api_token`、`readonly_token` 旧配置。
  `GET/POST /api/tokens`、`DELETE /api/tokens/{name}` 支持运行时创建与吊销（仅 admin）。
- `POST /api/policy/apply`：原子下发 whitelist/blacklist/port_acl/保护项目/L7/GeoIP/限速策略，
  支持 `dry_run` 预演、`changes` 差异返回与 `Idempotency-Key` 幂等重放；
  `GET /api/policy` 返回运行时生效策略与 `etag`。
- `GET /api/events?after_seq=&limit=`：攻击事件按单调序号增量拉取；
  `GET /api/events/stream`：SSE 实时推送（事件类型 `attack`）。
- `GET /api/version`：版本、API schema、能力清单与运行信息，供上游能力探测。
- `GET /api/openapi.json`：OpenAPI 3 描述，便于生成客户端 SDK。
- `POST /api/config/validate`：下发前校验配置（TOML 文本或 JSON）。
- 集成测试 `tests/api_control_test.sh`（22 项断言）。

#### 新增

- 控制台「系统设置」新增 **API Token 管理**：查看 Token 列表、创建运行时 Token（密钥仅显示一次）、吊销；
  运行时 Token 持久化到数据目录 `api_tokens.json`，服务重启后仍有效。
- 新增 **多通道告警通知**：支持通用 Webhook / 钉钉 / 企业微信 / 飞书 / Slack，
  可配置 DPS 阈值与冷却时间，支持测试发送与最近投递记录查询（`/api/notify*`）；
  控制台「告警通知」面板完成同等配置与测试能力。

#### 修复

- TUI 标题文案错误（“主机级 CC 防御盾” → “主机级 L3-L4 DDoS 清洗盾”）。
- 安装后输出控制台地址与**控制台密码**（仅显示一次），并把密码写入配置；
  升级场景保留现有密码。
- 未配置 `api_token` 时自动生成并写回配置文件，同时在启动输出中打印一次，
  不再只输出前缀。
- `reset-token` 生成的新密码写回配置文件，服务重启后仍然有效。

#### 变更

- `GET /api/policy` 读取运行时生效策略（不再只读配置文件），与 `apply` 结果保持一致。
- JWT 无变化；控制台登录 Cookie 逻辑不变。

## 0.5.2 (2026-11-02) — 统一命名 XuanArmor

### 变更（不兼容）

- 可执行文件：`eshield` → `xuanarmor`；Hub：`eshield-hub` → `xuanarmor-hub`。
- systemd 服务：`eshield.service` → `xuanarmor.service`。
- 配置/数据/日志路径：`/etc/eshield`、`/var/lib/eshield`、`/var/log/eshield`
  改为 `/etc/xuanarmor`、`/var/lib/xuanarmor`、`/var/log/xuanarmor`。
- eBPF 程序名、pinned link 与 bpffs 回退目录：`xuanarmor`、
  `/run/xuanarmor-bpf/xuanarmor_xdp_link`。
- Prometheus 指标前缀：`xuanarmor_*`。
- Rust crate 与二进制：`xuanarmor`、`xuanarmor-common`、`xuanarmor-ebpf`、`xuanarmor-hub`。
- 控制台会话 Cookie：`xuanarmor-token`。
- 环境变量：`ESHIELD_*` → `XUANARMOR_*`（程序与安装脚本仍识别旧名，便于迁移）。

### 迁移

- 旧版本（≤ 0.5.1）直接执行新的一键安装：脚本会停止旧服务、备份旧二进制/配置、
  复制并改写配置与数据到新路径，并创建 `/usr/local/bin/eshield` → `xuanarmor` 兼容软链。
- 也可手动迁移配置与数据目录后启动 `xuanarmor` 服务，确认 `/ready` 返回 200。

### 安装

```bash
curl -fsSL https://raw.githubusercontent.com/BlkSword/XuanArmor/main/scripts/install.sh | sudo bash
```

## 0.5.1 (2026-10-31) — 平滑升级

### 新增

- `[xdp].persist_link`（默认 `true`）：进程退出时不摘除 XDP 程序，旧程序继续过滤流量；
  新进程启动时由内核原子替换程序，升级/重启期间数据面不中断。
- `xuanarmor upgrade --binary <path>`：校验新二进制与配置 → 备份当前二进制 →
  停服 → 安装 → 启动 → 轮询 `/ready` 健康检查；失败自动回滚到备份并重启。
  支持 `--rollback <dir>`、`--no-systemd --pid <pid>`、`--exec-prefix`。
- `xuanarmor detach`：摘除网卡上的 XDP 程序（`persist_link = true` 时服务停止后程序仍会驻留）。
- `xuanarmor --version`。
- `scripts/install.sh` 支持管道一键安装（`curl … | sudo bash`）：未指定版本时自动解析
  GitHub 最新 Release；systemd 不可用时优雅降级；新增 `--no-start`、`--no-systemd`；
  内嵌 systemd 单元作为下载失败兜底；安装后轮询 `/ready` 做健康检查并给出排障提示。
  默认配置补充 `[xdp].persist_link`、`pin_path`。
- `scripts/install.sh` 升级路径优先调用已安装二进制的 `upgrade` 子命令；
  旧版本（无该子命令）回退为停服安装启动，并在升级时使用 `systemctl restart` 而非 `reload`。

### 变更

- 项目更名为 **XuanArmor**（原名 eShield）；可执行文件、systemd 服务名、配置路径与
  `XUANARMOR_*` 环境变量保持不变。

- 默认行为：`SIGTERM` 退出时保留 XDP 挂载（fail-closed）。设置 `persist_link = false`
  可恢复 v0.5.0 的「退出即卸载」行为。
- Web 监听改为 `SO_REUSEPORT`，并在退出时优雅关闭（排空在途请求）。
- 退出流程增加 8s 看门狗：后台任务异常不会阻塞 `systemctl stop`。

### 修复

- `scripts/install.sh`：修复 `--version` 等带值参数在 `set -e` 下静默退出；
  安装时创建 systemd 单元引用的 `/var/lib/xuanarmor`、`/var/log/xuanarmor` 目录；
  自动准备 bpffs 挂载（`/run/xuanarmor-bpf`），确保 XDP link 可 pin；
  systemd 不可运行时降级为仅安装二进制。
- `systemd` 单元允许写 `/sys/fs/bpf` 与 `/run/xuanarmor-bpf`，并声明
  `StateDirectory`/`LogsDirectory` 自动建目录。
- `probe_xdp` 兼容 `ip -j -d` 的 `attached[]` 结构，程序名未知时按已挂载处理，
  避免把已挂载状态误判为裸奔并反复重挂。

### 兼容性

- 新增配置项有默认值，旧配置文件可直接加载。
- 若服务停止后不希望保留 XDP 挂载，升级前将 `persist_link` 设为 `false`，或停止后执行 `xuanarmor detach`。

### 文档

- `README.md` / `README_EN.md`：一键部署移至「快速开始」首位，补充管道安装、指定版本、
  `--no-start`、源码构建与升级/回滚命令；控制台截图更新为 XuanArmor 品牌。
- 控制台版本号由构建时注入（`package.json` → `__APP_VERSION__`），侧边栏与运行状态显示 0.5.1。

### 测试

- 新增 `tests/upgrade_test.sh`，覆盖：退出后保留 XDP 挂载、pinned link 原子替换、
  升级健康检查、无效二进制拒绝、`detach` 摘除。

## 0.5.0 (2026-10-31) — 产品化与能力补齐

> 修复 v0.4.8 实测暴露的绕过面，新增可观测性、权限治理、审计防篡改与安装生命周期能力。
> 兼容性变更：`GET /api/auth/check` 由返回 `OK` 文本改为返回 `{"role":"admin"|"readonly"}`；
> `[port_rate_limit].enabled` 默认值由 `false` 改为 `true`；新增配置项 `readonly_token`、
> `[xdp].fragment_policy`、`[rate_limit].block_mode`、`[limits]`，旧配置可继续加载（均有默认值）。

### 正确性 / 绕过面修复

- **IPv4 非首片分片绕过 L4 防护**：v0.4.x 中非首片分片没有 L4 头，会跳过端口 ACL / 防护项目 /
  TCP / UDP / ICMP / L7 全部模块，实测伪造源分片 SYN/UDP Flood 可整段放行。新增
  `[xdp].fragment_policy = "pass" | "rate_limit" | "drop"`（默认 `rate_limit`）：按「协议 + 0 端口」
  在 `PORT_RATE_MAP` 聚合限速，不依赖源地址；`drop` 直接丢弃全部分片，`pass` 保留旧行为。
  新增规则/原因 ID `FRAGMENT=14`，计数 `fragment_blocked`。
  **注意**：`rate_limit` 依赖 `[port_rate_limit].enabled = true`；关闭端口聚合限速时分片等同 `pass`。
- **按目的端口聚合限速默认开启**：`[port_rate_limit].enabled` 默认由 `false` 改为 **`true`**。
  背景：v0.4.8 实测以伪造随机源 IP 打 20k pps 时 per-IP 黑名单/限速完全不触发、流量全部 PASS，
  `RATE_MAP` 被撑到 20000 条上限。端口维度不随源地址变化，是唯一兜底；本版同时把覆盖范围
  从 UDP/ICMP 扩展到 **TCP（新增）** 与非首片分片。新增规则/原因 ID `PORT_RATE=15`，
  计数 `port_rate_blocked`。
- **软封禁模式**：新增 `[rate_limit].block_mode = "hard" | "soft"`（默认 `hard`）。`soft` 只丢弃
  超限包、**不写黑名单**，流量回落后自动恢复；作用于全局限速、UDP Flood、ICMP Flood 三条超限路径。
  用于 NAT 出口 / 共享代理 IP 场景，避免一个用户触发阈值导致整段出口被封（误封代价从
  "整段出口不可用"降为"超限包被丢"）。
- **分片与伪造源的实测依据归档**：v0.4.8 实测数据（20k pps 随机源全 PASS、RATE_MAP 打满、
  分片大部分放行、单 IP 500rps CC 不触发策略）写入 `docs/capacity-planning.md`，作为参数默认值与
  能力边界文档的依据。

### 可观测性

- 新增 `GET /api/map-usage`：返回每个 eBPF map 的 `name/type/entries/max/ratio` 与
  `warn_threshold = 0.8`，数据来自后台采样缓存（`metrics_interval_s`，默认 30s），抓取路径不加锁。
- `/metrics` 新增 `xuanarmor_map_usage_ratio{name}`、`xuanarmor_fragment_blocked_total{policy}`、
  `xuanarmor_port_rate_blocked_total`；配合已有的 `xuanarmor_map_entries` / `xuanarmor_map_max_entries`
  可在 LRU 表被打满前告警（运维规则示例见 `docs/operations.md`）。
- `/api/stats` 新增 `port_rate_blocked`、`fragment_blocked`。
- `GET /api/config` 新增 `fragment_policy`、`rate_limit_block_mode`、`audit_path`、`audit_enabled`；
  `PATCH /api/config` 新增可写字段 `fragment_policy`、`rate_limit_block_mode`（带取值校验）。

### 安全与治理

- **RBAC-lite（只读 Token）**：顶层配置新增 `readonly_token`。使用该 Token 的请求只允许
  `GET`/`HEAD`/`OPTIONS`，写方法返回 `403 {"error":"read-only token: write operations are not permitted"}`
  （唯一例外：`POST /api/auth/logout`）。`GET /api/auth/check` 返回 `{"role":"admin"|"readonly"}`。
  适合 Prometheus 抓取、只读大屏与监控系统，避免把管理凭据发给监控。
- **审计哈希链防篡改**：文件审计后端每条记录追加 `seq`、`prev_hash`、`hash`，
  `hash = sha256(seq|prev_hash|规范化内容)`；进程重启自动从文件尾部恢复链，继续追加不破坏校验。
  新增 `GET /api/audit/verify`，返回 `{"ok":bool,"checked":N,"first_bad_seq":null|N,"path":"..."}`
  （未启用文件审计时返回 `{"ok":true,"enabled":false,"message":"..."}`）。
  早期版本写入的无 hash 记录在校验时跳过。
- **启动内存预检**：新增 `[limits]` 段——`min_memory_mb`（默认 512，低于该值告警）、
  `refuse_memory_mb`（默认 256，低于该值拒绝启动），可用 `XUANARMOR_ALLOW_LOW_MEMORY=1` 强制启动
  （不推荐）。背景：400MB 内存实例装 nginx + XuanArmor 后 `sshd` 失去响应（TCP 通但 banner 不返回）。
- **安装生命周期**：`scripts/install.sh` 新增 `--version <x.y.z>`、`--sha256 <hex>`
  （或 `XUANARMOR_EXPECTED_SHA`）、`--uninstall`、`--purge`、`--rollback [dir]`、`--help`。
  升级前自动把当前二进制/配置/systemd 单元/版本号备份到
  `/var/lib/xuanarmor/backup/<YYYYmmdd-HHMMSS>/`（只保留最近 5 份），升级过程先停服务再装新版本；
  卸载默认保留配置与数据，`--purge` 才删除 `/etc/xuanarmor`、持久化目录与 `/var/log/xuanarmor`。

### 文档与测试

- 新增 `docs/capability-boundaries.md`：逐条给出**现象 / 原因 / 缓解 / 现状**，
  覆盖 L3-L4 防护范围、不防 CC/HTTP Flood、不抗带宽耗尽、单 IP 封禁连带 NAT、伪造源与分片绕过、
  generic/native XDP 差异、SYN Proxy 实验特性、L7 仅首包 8 字节、IPv6 分片/SYN Cookie 限制、
  最小内存规格、Hub 非高可用等，并列出明确"不承诺"清单。
- 新增 `docs/capacity-planning.md`：归档单包 CPU 成本（UDP PASS ≈ 92ns、DROP ≈ 75ns）、
  4 vCPU 22–28 万 pps 的 CPU/ksoftirqd 数据、真实两机 135k pps 的 CPU/内存/API 延迟、
  攻击期正常流量 p50/p95/成功率变化、推荐规格（最小/推荐/高流量）、容量估算公式
  `所需核数 ≈ 峰值 pps × 单包成本(75~92ns) / 0.7`、eBPF map 内存占用（LRU 表按容量预分配，
  合计约 75–82MB）与调优建议。
- `docs/operations.md` 新增：升级/回滚/卸载流程、只读 Token 用法、审计链校验与巡检建议
  （含轮转边界的注意事项）、map 水位与 Prometheus 告警规则示例、低内存启动行为；
  修正日志/告警配置示例（`log_json`、`alert_webhook_url` 等顶层键）。
- `docs/api.md` 更新到 v0.5.0：新端点、新字段、新指标、403/错误码约定与 `/api/auth/check` 新响应。
- `README.md` / `README_EN.md`：能力列表、配置参考、认证、指标、审计、性能与文档索引同步，
  并链接到新的能力边界/容量规划文档。
- `packaging/config.example.toml`：补齐 `readonly_token`、`[xdp].fragment_policy`、
  `[rate_limit].block_mode`、`[limits]`，`[port_rate_limit].enabled` 改为 `true` 并说明原因；
  同时**修正文件结构**——原示例把 `[xdp]` 表头放在顶层配置项之前，导致 `log_level`/`web_bind`/
  `whitelist`/`api_token` 等键被 TOML 解析进 `[xdp]` 表而被静默忽略（用户照抄示例会拿到默认值）。
- `AGENTS.md`：版本号、配置段列表、已知约束与文档索引同步到 v0.5.0。

### 已知限制变化

- 分片绕过与伪造源绕过**已缓解但未根除**：伪造源的 per-IP 识别仍然不存在，端口聚合限速只是
  "限速兜底"；单 IP HTTP/CC Flood 仍不在防护范围内（详见能力边界 B1/B4/B5）。
- `[xdp].fragment_policy = "drop"` 可能影响依赖 IP 分片的合法大包/隧道，默认仍用 `rate_limit`。
- 审计链校验只覆盖当前 `audit.path` 文件；文件按大小轮转后，新文件链头指向旧文件，
  需在轮转前完成校验并归档（已写入运维文档）。
- Hub 仍为单实例有状态服务，未提供高可用；IPv6 扩展头/分片解析、SYN Cookie IPv6 仍未支持。

## 0.4.8 (2026-10-25) — 生产可用性硬化

### 控制台 v2 重构（高效商业控制台）

- **设计语言重做**：去掉彩色 KPI 卡片、渐变饼图、彩色胶囊标签、卡片阴影与 emoji 图标；
  改为「结构用线不用影 + 颜色只表达状态 + 数字等宽右对齐 + 34px 行高密度」的运维控制台。
  一句话：一屏多放 30% 信息，视觉噪声降到最低。
- **移除 ECharts**（此前占包体约 1MB），改为手写 SVG 组件：`LineChart`（折线/面积 + 悬停十字线与数值气泡）、
  `BarList`（横向条形，替代饼图，量级可直接比较）、`Sparkline`。
  `console/dist/index.html` 由 **1,262,674B 降至 239KB（gzip 80KB，-81%）**。
- **12 个页面全部重写**：总览 / 攻击事件 / 包日志 / 审计日志 / 防护模块 / 访问控制 / L7 指纹 /
  防护项目 / GeoIP 与情报 / 规则与 Hub / 系统设置 / 登录，保留原有全部数据与操作能力。
- 新增能力：总览 XDP 模式/挂载状态、Hub 连接、运行参数一栏；黑名单批量解除与「清理已过期」；
  访问控制原因/来源筛选；图表悬停读数；`?theme=dark|light` 演示参数。
- 壳层：208px 左侧分组导航（当前项左侧 2px 强调线）、44px 顶栏（面包屑 / 全局搜索 / XDP 状态 /
  实时指示 / 主题 / 退出），抽屉、弹窗、命令面板、Toast 全部换新视觉。
- 验证：`npm run build`（vue-tsc）通过；`scripts/wiring.mjs` 对 mock API 逐页断言
  11 个页面 + 访问控制三个 Tab + IP 详情抽屉全部渲染真实数据、无 `pageerror`。
- 文档：`console/README.md` 重写（设计原则、目录、数据模式、验证命令），
  `design-preview/` 保留原型与页面截图。

### XDP 挂载可信度（P0）

- 新增 `[xdp]` 配置段：`mode = auto|native|generic`、`disable_offloads`、`auto_reattach`。
  `mode = "native"` 时挂载失败**直接报错退出**，不再静默降级到 SKB（避免"以为在跑 native、
  实际性能只有几分之一"）。
- 挂载失败时输出可执行排障提示（含 `ethtool -k <iface> | grep rx-gro-hw`），并自动尝试关闭
  `rx-gro-hw` / `tx-checksum` 后重试一次。
- **根因已定位**：`virtio_net` 在宿主机实现 GRO_HW/CSUM 时 `virtnet_xdp_set()` 直接拒绝
  native XDP（内核报 `Can't set XDP while host is implementing GRO_HW/CSUM`）；本机
  `rx-gro-hw` 为 `[fixed]`，guest 侧无法关闭，因此只能 generic。该结论已写入文档。
- 新增 XDP 巡检任务（15s）：`ip -j link show` 校验网卡上是否真的挂着 `xuanarmor` 程序；
  被摘掉/驱动重置时 `/ready` 立即返回 503、`/api/stats` 输出 `xdp_attached/xdp_mode`，
  并按 `auto_reattach` 自动重挂。控制台顶栏显示 `XDP native/generic/未挂载`。

### 误封风险（P0）

- `[rate_limit]` 默认 `threshold` 由 200 提到 2000（≈2500pps 持续速率），默认封禁时长
  300s 降到 120s。原默认值在 100ms tick + 7/8 衰减下约 250pps 即触发，对 NAT 出口、
  健康检查、API 客户端过于激进。
- 配置样例补充"threshold 是突发信用"的公式与换算说明。

### SYN Proxy（实验特性定级）

- Cookie 有效熵由 24 位提升到 30 位（高 2 位 MSS 档位 + 低 30 位校验），新增单测校验位布局。
- 文档/控制台明确标记为**实验特性**：IPv4-only、30s 挑战窗口内合法连接会失败、
  带 IP option/载荷的 SYN 仍直接 DROP；不建议作为对外卖点或默认开启。

### 部署安全（P0）

- 控制台在非环回监听且未设置 `XUANARMOR_ASSUME_TLS_PROXY=1` 时打印**明文 HTTP 告警**
  （token 被嗅探即可完全接管）。
- `xuanarmor-hub` 未配置 `--node-tokens-file` 且非环回监听时告警：master token 可冒充任意
  `node_name`，多节点环境必须使用 per-node token。
- `/api/stats` 新增 `xdp_attached` / `xdp_mode`；`/ready` 响应体新增同名字段。

## 0.4.7 (2026-10-06)

> **控制台入口变更**：`/` 与 `/login` 统一提供 Vue 3 单文件 SPA；旧版 `xuanarmor/web/{index.html,css,js}`、`xuanarmor/src/echarts.min.js`、`xuanarmor/src/login.html` 已删除。新 API：`GET /api/blacklist`、`GET /api/whitelist`。

### 新增

- **控制台重构为 Vue 3 单文件 SPA**：新增 `console/` 前端工程（Vue 3 + TypeScript + Vite + ECharts），构建产物 `xuanarmor/web/app.html` 由 `include_str!` 嵌入二进制；页面覆盖总览、攻击事件、包日志、审计日志、防护模块、访问控制、L7 指纹、防护项目、GeoIP 与情报、规则与 Hub、系统设置与登录；支持命令面板、深浅色切换、live/mock 自适应数据源与运行参数热更新。
- 新增 `GET /api/blacklist` 与 `GET /api/whitelist`，返回实时 eBPF 黑名单与白名单 CIDR。
- 新增 `console/scripts/mockapi.py` 与 `console/scripts/wiring.mjs`：按真实 API envelope 做前后端接线回归（11 页面 + IP 详情抽屉）。

### 修复

- 对齐控制台与后端 API 契约：统一 `{series}`、`{modules}`、`{events}`、`{entries}`、`{items}`、`{patterns}`、`{projects}` 等响应 envelope，补齐协议号/动作号/规则名/时间戳/payload 映射。
- 修复前端模块开关 patch 键与 `RuntimeConfigPatch` 不一致的问题，新增按模块 ID 生成 patch 的映射（含 `port_rate_limit`、`adaptive` 对象）。
- `/api/metrics/series` 新增 wall-clock `timestamp_ns` 字段；前端改用后端参数名 `duration_s`。
- `/api/l7-patterns` 与 `/api/port-acl` 的上限校验对齐 `MAX_L7_PATTERNS=8` / `MAX_PORT_ACL=32`，`init_l7_patterns_map` 同步按常量清理与写入。
- `DELETE /api/blacklist` 改为幂等，条目已不存在时不再返回底层 map 错误。
- IP 详情抽屉接入 `/api/ip-detail` 与 `/api/ip-series`；GeoIP 重载、威胁情报同步、Hub 节点列表分别接入真实接口。

### 改进

- 移除 `web.rs` 中不再使用的 ECharts 与旧版控制台静态资源表，并删除 `xuanarmor/web/{index.html,css,js}`、`xuanarmor/src/echarts.min.js`、`xuanarmor/src/login.html`；musl release 二进制由 9.94MB 回落到 8.71MB。
- `web.rs` 中攻击事件的规则显示名收敛到 `rule_display_name()`，消除重复 match。

### 测试与文档

- 新增 `docs/test-report-2026-10.md`：v0.4.6 云内网三节点极限测试报告，含环境、用例数据、评价与未测试项。
- 新增 `docs/coupling-review.md`：数据面/控制面/Hub/前后端契约的耦合性评估与重构优先级。
- `docs/benchmark.md` 增加 v0.4.6 云内网实测汇总；`README.md`、`docs/api.md` 同步新版控制台说明。


## 0.4.6 (2026-09-29)

> **兼容性变更**：为满足 Linux 内核 7.0 verifier 的 100 万指令处理上限，`port_acl` 规则上限由 128 调整为 32，`l7_scan.patterns` 上限由 16 调整为 8；超限配置在 `xuanarmor check` 阶段拒绝。需要更多规则时应拆分配置；哈希匹配方案尚未实现。

### 新增

- **可选连接跟踪 / CC 防御（`[conn_track]`）**：新增 eBPF `CONN_TRACK` LRU Hash，按源统计窗口内未完成握手的半连接数；仅 SYN/ACK/RST 访问 map，普通数据包零额外开销；超过阈值执行 DROP；默认关闭，支持防护项目位图控制；Web 控制台与 Prometheus 新增 `conn_track_blocked` 指标；netns 新增半连接拦截与 ICMP 不误伤用例。
- **Hub 每节点 Token**：`xuanarmor-hub` 新增 `--node-tokens-file`，每行格式为 `node_name:token`；节点专属 Token 认证后，Hub 强制使用认证节点名记录策略与限流，防止请求体伪造 `node_name`；master token 保持兼容；新增 Hub `/login` 页面与 Dashboard Token 持久化。
- **控制台全量替换**：浅色优先并跟随系统 `prefers-color-scheme`；纯文字导航；总览 KPI 扩展为 18 项；全部已实现模块的开关与参数集中管理；新增 `Ctrl/Cmd+K` 命令面板与 `g` 系列快捷键；移除威胁雷达、世界地图与装饰性图标；攻击事件、防护规则、实时流量、审计、集群、设置页面统一样式。
- **内核 7.0 兼容与工具链固定**：固定 `nightly-2026-07-31` 与 `bpf-linker 0.10.4`；新增 `XUANARMOR_XDP_MODE=skb|generic` 强制 SKB 通用模式；`xtask`、CI、Docker、release 脚本同步固定工具链。
- **防护项目数据面落地**：新增 `PROJECT_POLICY` map，按目标 IPv4 + 端口 + 协议匹配；PASS/DROP/DEFEND 在数据面生效；DEFEND 按 `enabled_modules` 位图过滤全局模块；CIDR 展开下限 `/24`，项目上限 8192。
- **GeoIP allowlist 与 default_action**：新增 `GEOIP_ALLOWED_V4/V6` LPM Trie；支持仅放行 allow 列表、其余丢弃；CSV 解析结果按路径/mtime/大小缓存，reload 时文件未变化直接复用。
- **按目的端口限速（`[port_rate_limit]`）**：按协议 + 目的端口固定窗口限速，降低换源 IP 绕过 per-IP 限速的风险；超限仅 DROP，不自动加入黑名单；默认关闭。
- **数据面高频写路径采样**：Trust PASS 更新 1/64 采样并按 64 倍权重补偿；信任分已归零的 DROP 1/16 采样；`BLACKLIST` 命中 `hit_count` 1/16 采样；`TOP_ATTACKERS` 1/16 采样；黑名单命中的 DROP 不再写 RingBuf 事件。
- **控制面性能优化**：事件批量聚合与加权自适应窗口、时序 VecDeque 环形缓冲、Hub 策略索引与 redb range 增量查询、Hub merge 分批提交、审计文件句柄复用、威胁情报批量封禁、包日志批量写、黑名单新增/命中代数拆分、GeoIP 解析缓存。

### 修复

- 修复 Danger Signal 采样后未更新 `danger_level` 的问题；用户态现在按采样值与上一等级写入 eBPF `CONFIG` map。
- 修复自适应引擎滑动窗口内存持续增长问题：窗口改为 `(timestamp, count)` 加权结构并设置硬上限。
- 修复 Hub 增量分页游标丢失同时间戳分组、限流回填、过期策略清理与 tombstone 删除问题。
- 修复速率计数器不足一个 tick 时重复累加导致低速率流量误封；`decay_counter` 保留 sub-tick 余量。
- 移除 SYN/UDP/ICMP Flood 与全局速率限制之间的重复计数。
- 修复 RingBuf 采样载荷未复制真实 L7 payload、verifier 未释放引用、early return 顺序导致的加载失败。
- 修复共享结构体 `repr(C)` 隐式 padding 未初始化导致的 eBPF Pod 未定义行为。
- 修复 Web 前端 `RULE_MAP` 与后端 `rules` 常量不一致（6-10 偏移 1 位、缺少 11/12）。
- 修复 `web_bind` 缺少 host:port 校验；修复审计文件 `list` 大文件反向读取；修复 timeseries 时间戳与快照逻辑。
- 修复 Hub `delete_policy` / `merge` / `prune` 全量扫描与策略索引不一致问题。
- 修复 `blacklist_sync` 覆盖 Hub 策略来源导致 Hub DELETE 后无法解封的问题。
- 修复 `tests/netns_test.sh` 统计断言时序（改为轮询 stats API）与跨测试 store 污染。

### 改进

- 移除死配置：`SynProxyConfig.backend_ports/max_conns/conn_timeout_s`、`PortRateLimitConfig.decay_num/decay_den`、`ebpf_debug`。
- 黑名单新增与命中代数拆分，`blacklist_sync` 空闲期跳过全量 map 扫描；威胁情报 drop feed 改为批量封禁。
- Hub 增量查询改为 redb `range` 扫描，跳过历史策略行；Hub 策略表按 1000 条分批提交。
- 审计文件 append 复用句柄，轮转或 inode 变化时自动重开。
- 控制台登录页与 Hub Dashboard 跟随系统主题；命令面板与快捷键补充。
- 性能文档更新为 veth 大包实测数据、采样优化说明与物理网卡/小包 pps 未实测的边界。

### 测试

- 单元测试：`cargo test --workspace --exclude xuanarmor-ebpf` 共 57 项通过。
- netns 集成测试：`XUANARMOR_TEST_XDP_MODE=skb bash tests/netns_test.sh` 12 项全部通过（内核 7.0），覆盖黑名单、TCP RST、速率限制、SYN Cookie、UDP/ICMP Flood、L7、SIGHUP、自适应、GeoIP、威胁情报、防护项目、分片与连接跟踪。
- Hub-Node 集成测试：`XUANARMOR_XDP_MODE=skb bash tests/hub_node_test.sh` 8 项全部通过（含每节点 Token）。
- 冒烟测试：`XUANARMOR_XDP_MODE=skb bash tests/full_attack_test.sh` 通过。
- 静态检查：`cargo fmt --check`、userspace+eBPF clippy（`-D warnings`）通过。
- README 中英文重写为正式技术文档，补充架构、配置、性能与限制说明。


## 0.4.5 (2026-07-18)

### 新增

- **控制台全面重写**：新控制台位于 `xuanarmor/web/`，原生 ES modules + 模块化 CSS，无前端构建链，仍全部嵌入单二进制。
  - 暗色优先 SOC 视觉体系（完整 design tokens，暗/亮双主题），统一 SVG 线性图标，替换 emoji。
  - 九个页面：总览 / 攻击事件 / 包日志 / 审计日志 / 防护策略 / 规则中心 / 安全运营 / 集群节点 / 设置。
  - 总览页：6 张 KPI 卡（sparkline + 模块状态点）、按防御模块分解的趋势图（折线/堆叠 + 15分钟~24小时四档）、实时拦截事件流、协议分布环图、TOP 端口、TOP 攻击源。
  - 全局 IP 搜索（`/` 聚焦，Enter 直达 IP 情报抽屉）；IP 情报抽屉展示信誉分、采样包、端口分布与攻击趋势，可直接封禁/解封。
  - 审计日志页：服务端过滤 + 真分页 + SSE 实时插入 + CSV 导出。
  - 防护策略页：模块开关即改即存，参数表单保存完整子对象；防护项目可视化管理。
  - 骨架屏 / 空态 / 错误态三态统一；轮询随页面切换自动启停。
  - 旧版单文件控制台保留在 `/legacy`，将于下个版本移除。
  - 新增 `tests/remote/console_verify.sh` 端到端验证（27 项检查）。
- **TOP 攻击源趋势**：攻击事件页新增 TOP5 攻击源趋势折叠卡片，调用既有 `GET /api/metrics/attacker-series`，按时间范围（与总览趋势联动）绘制逐间隔丢包数多线图，10s 轮询随页面卸载停止。

### 修复

- **Ring Buffer 幻影事件（严重）**：`event_consumer` 与 `packet_log` 每批事件都重建 aya `RingBuf` 句柄，aya 的 `pos_cache` 初值为 0，consumer 位置越过 producer 后已消费事件被无限重读——空流量下持续读出 4096 条/批的旧事件，CPU 占满一个核，并拖慢 Hub 策略上报。现改为启动时 `take_map` 取出 map 所有权、RingBuf 句柄随消费任务常驻；`packet_log` 消费不再需要 Ebpf 锁。
- **趋势图 X 轴标签重复**：采样间隔 <60s 时标签降级为 `HH:MM:SS`；`categoryAxis` 启用 `hideOverlap` 自动抽稀。
- **趋势图 legend 与 Y 轴刻度重叠**：legend 改为单行滚动（`type: 'scroll'`），grid top 从 34 提升到 40。
- **feed 卡片头部拥挤**：`.card-head` 增加 `flex-wrap: wrap`，窄宽度下工具区自动换行。

- **攻击事件 / 包日志时间戳错误**：`/api/attack-events` 与 `/api/packets` 返回的 eBPF 单调时钟纳秒未转换为 wall-clock，前端显示为"1970 + 开机时长"；后端现统一转换后返回。
- **reset-token 后 SSE 断流**：`POST /api/auth/reset-token` 现在同步 `Set-Cookie`，EventSource（仅可携带 cookie）不再因旧令牌失效而 401。
- **保存速率限制参数强制开启开关**：新防护策略页以当前 config 快照为底叠上表单值提交完整子对象，不再硬编码 `enabled: true`。
- **审计页 SSE 状态标签失效**：新版消除了重复的 `id="sse-status"`，SSE 三态（已连接/连接中/重连中）全局可见。
- 清理旧控制台死代码：未使用的防护模块 modal、`attackerChart`、未实现的"全局搜索"注释。

### 改进

- 版本号显示改为读取后端 `/api/config` 的 `version` 字段，不再使用硬编码 fallback。

## 0.4.2 (2026-07-12)

### 新增

- **分布式 Hub-Node 协同免疫**：新增 `xuanarmor-hub` 二进制，作为策略聚合中心。
  - 节点通过 `[hub]` 配置上报本地黑名单/Trust Score 到 Hub。
  - 节点从 Hub 拉取其他节点策略与 Hub 威胁情报，实现跨节点共享免疫记忆。
  - Hub 端点：`/api/v1/policies`、`/api/v1/policies/deleted`、`/api/v1/rules`、`/api/v1/nodes`、`/api/v1/stats`。
  - 节点端代理：`/api/hub/status`、`/api/hub/proxy/*`。
- **规则包统一下发**：Hub 可统一下发端口 ACL、L7 指纹、防护项目到所有节点。
- **tombstone 删除同步**：Hub DELETE 策略后生成墓碑记录，节点拉取后自动解封。
- **多 Hub URL 故障转移**：节点 `urls` 支持配置多个 Hub 地址，失败自动轮询切换。
- **Hub Dashboard**：独立 Web 页面展示在线节点、聚合策略、全局统计。
- **节点集群页面**：节点 Dashboard 新增「集群节点」卡片，展示本节点到 Hub 的连接状态与在线节点列表。
- **Hub TLS 支持**：Hub 可自带 rustls；节点侧 reqwest 支持 CA、客户端证书、跳过校验。
- **Hub 威胁情报 feed**：Hub 可统一拉取外部 feed 后分发给各节点。
- **集成测试**：新增 `tests/hub_node_test.sh`，覆盖节点上线、心跳、策略上报、peer 策略拉取/封锁、Hub 删除解封、规则同步、Dashboard。

### 修复

- 修复 BlacklistSync 覆盖 Hub 策略来源的问题，确保 Hub DELETE 后能正确解封。
- 修复节点应用 Hub 策略时回传本节点策略导致的永久封禁问题：现在会跳过 `source_nodes` 包含本节点名的策略。
- 修复 `tests/hub_node_test.sh` 跨测试 store 污染问题，启动时清理上次失败的持久化数据。

### 改进

- `packaging/config.example.toml` 补充完整 `[hub]` 配置示例（含 `sync_rules_enabled`、`sync_rules_interval_s`、`tls`）。
- 文档更新：`README.md`、`README_EN.md`、`docs/distributed-architecture.md`、`docs/deployment.md`、`docs/operations.md`、`docs/api.md`、`docs/development-plan.md`、`ROADMAP.md` 同步反映 v0.4.2 分布式能力。

## 0.3.4 (2026-07-11)

### 修复

- **协议维度丢包统计与全局计数不一致**：在 eBPF `GlobalStats` 中新增 `tcp_dropped` / `udp_dropped` / `icmp_dropped` / `other_dropped` 计数器，所有 DROP 路径按协议直接累加，用户态每秒从 Per-CPU map 同步，避免依赖 RingBuf 事件导致的 `tcp_dropped` / `top_ports` 与 `total_dropped` 量级不匹配。
- **Ring Buffer stale 事件残留**：将启动 drain 时机提前到 XDP 挂载之前，杜绝挂载瞬间产生的事件被误判为残留事件；同时确保 `program_start_ns` 在数据面启动前已写入。

### 改进

- **eBPF 代码去重**：提取 `rate_counter.rs`（共享速率衰减逻辑）和 `blacklist.rs::add_to_blacklist`（共享黑名单插入），四个 flood 模块不再各自复制相同逻辑。
- **纯函数提取与单元测试**：新增 `xuanarmor-common/src/pure.rs`，将 `build_cookie`、`checksum`、`tcp_checksum`、`decay_counter`、`match_port_acl_entry`、`mix`、`mss_to_idx` 等无 eBPF 依赖的纯函数提取出来，并编写 20 个单元测试覆盖校验和、Cookie 构造、速率衰减、ACL 匹配逻辑。
- **优雅退出（XDP 卸载）**：保存 `xdp_link_id`，SIGTERM/SIGINT 时显式 `xdp.detach()` 卸载 XDP 程序，避免遗留悬空钩子。
- **时间函数统一**：新增 `xuanarmor/src/time.rs`，所有写入 eBPF map 的时间戳统一使用 `CLOCK_MONOTONIC`；告警等 wall-clock 场景保留 `SystemTime` 并添加注释说明。
- **`BLOCK_PERMANENT` 常量**：消除 `blocked_until_ns == 0` 语义歧义。
- **审计日志文件持久化**：新增 `FileAuditBackend`，支持 JSON Lines 格式 + 自动轮转；新增 `[audit]` 配置段。
- **API 错误格式统一**：所有 API 端点错误统一返回 `{"error":"..."}` JSON 格式。
- **install.sh 改进**：版本号从 `Cargo.toml` 自动解析；service 路径修正为 `packaging/xuanarmor.service`；默认白名单与 `config.example.toml` 对齐。
- **Token 日志安全**：自动生成的访问令牌仅打印前 8 位前缀且降级为 `warn`。
- **Dashboard ECharts 离线化**：ECharts 库嵌入二进制，不再依赖外部 CDN。
- **Dashboard HTML 转义**：所有用户/服务端数据在 `innerHTML` 渲染前经过 `escHtml()` 转义，防止 XSS。
- **审计日志服务端过滤**：`/api/audit` 新增 `filter` 查询参数，支持服务端全文过滤与分页。
- **HTTP 请求日志中间件**：记录 method、path、status、耗时、客户端 IP。
- **请求体大小限制**：超过 1 MiB 的请求返回 413 Payload Too Large。
- **TUI 异步化**：`reqwest::blocking` 替换为异步 `reqwest::Client`。
- **`/ready` 端点**：真实检查 eBPF 程序是否已加载，而非空返回。
- **Dashboard 导航优化**：合并冗余页面，侧边栏从 6 页精简为 4 页分类（监控/防护/安全运营/系统）。

## 0.3.3 (2026-07-07)

### 修复

- **事件消费高 CPU / 统计不一致**：SYN Flood / UDP Flood / ICMP Flood / rate_limit / blacklist 等高频率 DROP 路径不再写入 RingBuf，避免海量事件 backlog 占满单核并导致 `total_dropped` 与 `top_attackers` 量级不一致。
- **黑名单拦截计数失真**：新增 `GlobalStats.blacklist_blocked`，由 eBPF 数据面直接累加，不再依赖 RingBuf 事件。

### 改进

- **TOP 攻击源实时同步**：用户态新增后台任务，每秒从 eBPF `BLACKLIST` map 读取 `BlockEntry.hit_count` 重建 `top_attackers`，来源统计与全局丢包计数保持同步。

---

## 0.3.2 (2026-07-07)

### 修复

- **Dashboard 登录后仍被重定向**：登录接口现在写入 `xuanarmor-token` Cookie，认证中间件同时支持 `Authorization: Bearer <token>` 和 `Cookie: xuanarmor-token=<token>`，解决控制台输入 Token 后仍停留在登录页的问题。
- **事件消费高 CPU**：SYN Flood / UDP Flood / ICMP Flood / L7 / BLACKLIST / GEOIP 事件不再进入自适应引擎，避免海量事件反复操作 DashMap 占满 CPU。
- **启动统计被旧事件污染**：Ring Buffer 残留 stale 事件 drain 上限从 100 万提高到 5000 万，防止前一次测试的巨量事件污染新进程统计。

### 改进

- `.sync_remote.py` 支持 SSH 私钥认证，优先使用 `~/.ssh/id_ed25519` 等常见私钥，不再强制依赖 `.remote_pass`。

---

## 0.3.1 (2026-06-20)

### 重大变更

- **移除 WAF 与 Challenge 模块**：项目重新聚焦网络层 DDoS 清洗，不再内置 HTTP WAF 与 JS Challenge 能力，以降低 eBPF verifier 压力和代码复杂度。

### 新增

- **TCP RST 回包**：丢弃 TCP 连接时可选立即回复 RST，避免客户端持续重传。
- **RST 诊断计数器**：`tcp_rst_sent` / `tcp_rst_fail` / `tcp_rst_attempt` 统计并同步到 `/api/stats`。
- **eBPF 全局统计同步**：`total_packets`、`total_dropped`、`total_passed` 以及各分类计数改由 eBPF Per-CPU `GLOBAL_STATS` 每秒同步到用户态，避免 Ring Buffer 事件丢失/重复导致的统计失真。
- **Ring Buffer 防污染**：启动时 drain 残留事件，并基于 `CLOCK_MONOTONIC` 时间戳过滤 stale 事件。
- **控制台侧边栏重组**：分为“统计 / 防护项目 / 防护策略 / 攻击日志 / 系统”五个分组。
- **控制台动态卡片**：总览页指标数字增加计数动画、涨跌箭头、实时呼吸灯和 30 点 Sparkline 趋势图。
- **认证与令牌管理**：CLI 支持 `reset-token`，控制台登录页支持防暴力破解。
- **集成测试增强**：新增 `tests/full_attack_test.sh`，覆盖 UDP/ICMP/SYN Flood 完整攻防场景。

### 改进

- 优化事件消费器 CPU 占用：批量消费 + 批间 sleep，避免饿死 Web/API。
- 调整自适应引擎触发逻辑，仅在启用时处理事件并扩大消费批量。
- 隐藏控制台侧边栏滚动条，保持可滚动但视觉更干净。
- 同步重写中文/英文 README，移除 WAF/Challenge 描述，补充攻击者成本分析。

### 修复

- 修复 Port ACL dport 字节序读取问题。
- 修复 WAF DROP 路径未回 RST 的问题（后续随 WAF 整体移除）。
- 修复 `GLOBAL_STATS` 从 PerCpuArray 用户态读取丢失 CPU 值的问题。

---

## 0.2.0

- 初始完整功能版本：eBPF/XDP 数据面、Rust 控制面、Dashboard、CLI、TUI、审计日志、GeoIP、威胁情报、自适应阈值、防护项目分组等。

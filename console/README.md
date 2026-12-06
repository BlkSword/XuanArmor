# XuanArmor Console

XuanArmor 控制台前端工程。Vue 3 + TypeScript + Vite，构建产物是**单文件 HTML**，
由 `xuanarmor/src/web.rs` 通过 `include_str!("../web/app.html")` 嵌入二进制。

## 技术选型

| 层 | 选择 | 说明 |
|---|---|---|
| 框架 | Vue 3.5（`<script setup>` + TypeScript） | 组件化，组合式 API |
| 路由 | vue-router 4（hash 模式） | 单文件产物无需服务端 fallback |
| 图表 | **自研 SVG 组件**（`LineChart` / `BarList` / `Sparkline`） | 无第三方图表库，体积与首屏均更优 |
| 构建 | Vite 6 + vite-plugin-singlefile | 输出单一 `dist/index.html` |
| 样式 | 原生 CSS + design tokens | 浅/深两套 token，跟随系统或手动切换 |
| 测试 | `vue-tsc` 类型检查 + `scripts/wiring.mjs` 端到端接线检查 | 见下 |

不引入 UI 组件库：表格、抽屉、弹窗、命令面板、开关、分段控件均为自研手写，
以保证统一的高密度运维视觉语言。

## 设计系统 v4「墨甲」（Ink Armor）

方案与规范见 `design/console-v4/`（`PROPOSAL.md` + 可交互原型 `prototype.html`）；
各页面截图在 `design-preview/v4/`（`node scripts/visual-check.mjs` 生成）。

五条硬规则（实现于 `src/styles/app.css` 顶部 token 与各组件）：

1. **用光分层，不用线分层**：画布 / 凹陷 / 卡片 / 悬停 / 浮层五层亮度差；线只分隔「不同对象」，卡片内部不画线。
2. **颜色有立场**：`accent`=可交互 / 放行，`danger`=丢弃 / 危险，`warn`=挑战 / 注意，`ok`=健康；红色只表示「被丢弃的量」。
3. **数字是主角**：等宽 tabular-nums、右对齐、千分位；IP / 端口 / 时间 / 规则 ID 统一 `--font-mono`；关键数字 28–40px。
4. **密度可调**：标准行高 40px、紧凑 34px（`html[data-density=compact]` 只改四个变量，组件不动）。
5. **一屏一个焦点**：页面标题 22 / 卡片标题 14 / 正文 13 / 标签 11.5 / 微标签 11；总览第一屏是「盾甲态势」Hero（状态 + 入站 / 丢弃 / 拦截率 + 流量清洗示意）。

深色为默认（墨甲），浅色为「霜甲」（`html[data-theme=light]`）；`store.theme` 支持 system / light / dark（默认 dark），
`?theme=dark|light`、`?density=compact` 可临时覆盖。旧的四套色板（teal / lime / mono / classic）已移除。

字体：内嵌 Geist / Geist Mono（OFL-1.1，latin 子集 52.5KB → base64 70KB），中文走系统字体栈。
单文件产物约 487KB（gzip 约 185KB）。

## 目录结构

```
console/
├─ src/
│  ├─ components/       # LineChart / BarList / Sparkline / KpiCard / PanelCard / UiSelect
│  │                    # SideNav / TopBar / HeroStatus / ScrubFlow / BrandLogo
│  │                    # SlideDrawer / ModalDialog / CommandPalette …
│  ├─ views/            # 11 个页面：总览、分析、攻击、包日志、审计、名单、规则、编排、节点、设置、登录
│  ├─ api/              # client.ts（live/mock 自适应）+ mock.ts + types.ts
│  ├─ stores/           # app（统计/主题/刷新）、ui（抽屉/弹窗）
│  ├─ router/           # 路由与左侧导航分组
│  ├─ utils/            # 数字/时间格式化
│  ├─ composables/       # useTicker（数字滚动）
│  ├─ styles/app.css    # design tokens + 壳层与全部组件样式
│  └─ styles/pages/     # 各页面独有布局（选择器以页面根类开头）
├─ scripts/mockapi.py   # 本地 mock API + SPA 宿主（接线测试用）
├─ scripts/wiring.mjs   # Playwright 驱动，逐页断言「渲染的是真实 API 数据」
├─ scripts/visual-check.mjs  # 逐视图布局/对比度/字号自检 + 截图（design-preview/v4/）
├─ scripts/inspect.mjs  # 组件命中地图 + 截图亮度地图（看不到图时核对构图）
├─ scripts/data-audit.mjs     # 前后端数据一致性：原始 API JSON ↔ 页面 DOM 逐项比对
├─ scripts/live-check.mjs     # 已部署实例：登录 + 逐页布局巡检 + 截图
├─ scripts/live-func.mjs      # 已部署实例：功能交互验收
├─ design-preview/      # 设计原型与页面截图（非构建产物）
├─ vite.config.ts
└─ package.json
```

## 开发与构建

```bash
cd console
npm install
npm run dev        # 本地开发（file 协议或接口不可达时自动使用 mock 数据）
npm run build      # vue-tsc 类型检查 + 产物 dist/index.html
```

构建后同步到 Rust 侧（页面会内嵌进 `xuanarmor` 二进制）：

```bash
cp console/dist/index.html xuanarmor/web/app.html
```

## 数据模式

`src/api/client.ts` 自动判断：

- 通过 XuanArmor 服务访问（http/https）：调用真实 `/api/*`，登录态**只用**后端下发的
  `xuanarmor-token` HttpOnly Cookie；浏览器侧不再保存明文 Token，也不发送
  `Authorization: Bearer`（否则会绕过 HttpOnly 防护，见审阅问题 P0-3）；
- 直接打开 `dist/index.html`（file://）或显式 `?mock=1`：使用 `mock.ts` 的样例数据；
  顶栏只显示连接状态（实时/离线），不会把样例数据标成"演示数据"谎称实时；
- 可用 `?mock=1` / `?live=1` 强制模式；`?theme=dark|light` 可覆盖主题（演示/截图用）。

## 验证

```bash
# 1) 类型检查 + 构建
npm run build

# 2) 视觉自检：file:// 打开产物（自动走 mock 数据），逐视图检查
node scripts/visual-check.mjs            # 全部视图：横向溢出 / 文本裁切 / 重叠 / 对比度 / 最小字号 / 脚本错误
node scripts/visual-check.mjs overview   # 只跑名字里含 overview 的视图
node scripts/inspect.mjs "#/overview" dark 1440 900   # 组件命中地图 + 亮度地图

# 3) 接线检查：mock API 与单文件产物一起跑，逐页断言关键字段来自 API
python scripts/mockapi.py 8898 &
node scripts/wiring.mjs            # 10 个页面 + 页签 + 旧路径重定向 + 抽屉 + 默认主题/密度 + 下拉 + 流量示意

# 4) 前后端数据一致性：逐页把原始 API JSON 与页面显示值逐项比对（只读）
node scripts/data-audit.mjs                                   # 本地 mockapi（数据静态，逐值精确比对）
LIVE_TOKEN=<api_token> node scripts/data-audit.mjs            # 真实后端（逐秒量用采样区间比对）

# 5) 已部署实例验收（真实浏览器登录 + 逐页 + 功能交互）
LIVE_TOKEN=<api_token> node scripts/live-check.mjs   # 登录 → 逐页巡检 + 截图（design-preview/live/）
#   live-check 同时按 URL 归类 4xx/5xx：只有登录页 /api/auth/check 的 401 算预期（它就是认证探测），
#   其余意外失败会让脚本以非 0 退出；登录页正常情况下也不应再出现任何业务请求失败。
LIVE_TOKEN=<api_token> LIVE_WRITE=1 node scripts/live-func.mjs  # 页签/抽屉/命令面板/时间范围/主题密度/CSV 导出/封禁解封+审计
```

`wiring.mjs` 覆盖：overview / analytics / attacks / packets / audit / lists / rules /
orchestrate / nodes / settings，名单页的白名单与地域 Tab、规则页的 L7 Tab，
旧路径（/access、/geoip、/l7、/modules）重定向，默认主题/密度断言、自定义下拉（鼠标 + 键盘）、
流量示意的流动状态、自定义下拉、`no-live-word`（界面文案不再出现「实时」），以及 IP 详情抽屉，并断言页面无 `pageerror`。

## 主题、密度与动效

- 主题：`墨甲`（深色，默认）/ `霜甲`（浅色）/ 跟随系统；`?theme=dark|light` 临时覆盖。
- 密度：标准 / 紧凑；`?density=compact` 临时覆盖。两者都写 localStorage，不进服务端配置。
- 动效零依赖、全部手写：页面淡入、卡片 5px 入场（最多错峰 4 档）、KPI 数字滚动（`useTicker`）、条形生长、
  抽屉滑入、弹窗缩放、Toast 进出场、页签下划线、顶栏滚动阴影、威胁线、流量示意的流动虚线与盾牌脉冲；
  系统开启「减弱动效」时全部关闭（`prefers-reduced-motion`）。
- **流量清洗示意**（`ScrubFlow.vue`）：放行流只要有流量就流动，丢弃流只在有丢弃时流动且更快；
  速度随流量按对数变化（1 pps ≈ 2.0s，1 Mpps ≈ 0.6s），完全没有流量时静止。
- **折线图**（`LineChart.vue`）：高波动数据先按桶聚合（均值 + 桶内 min/max），再按反向率自适应平滑（1-2-1 加权，最多 3 遍），
  最后用三次贝塞尔连线；桶内波动画成极淡包络带，真实尖峰不会被平滑掉。低量级 Y 轴凑 4 的倍数刻度（整数、峰值不顶边），
  工具提示始终显示原始值——低流量 pps 在 7~10 之间抖动时不会糊成「密集横线」。
- **下拉**（`UiSelect.vue`）：不使用原生 `<select>`（弹层由系统绘制、深浅色不跟随主题），
  统一为自绘按钮 + 列表框；弹层 Teleport 到 body，不被表格裁剪；支持 ↑↓/Home/End/Enter/Esc/Tab 与首字母跳转。
- 全局交互：时间范围（15m/1h/6h/24h）存在 `stores/app` 并写进 URL `?range=`，总览与分析页共用；
  `g` 前缀跳页、`⌘K` 搜对象（IP 直达抽屉/封禁/筛选）、`/` 搜索、`r` 刷新；攻击事件页支持 `j/k/x/b/Enter`。
  切页会自动关闭对象抽屉。
- `/analytics` 是回看页：时序点里的 `*_blocked` 是累计快照，前端相邻两点相减得到区间增量；
  后端降采样取桶内最后一个累计值，所以降采样后差分仍然准确。
- **口径**（与后端 `main.rs::sync_global_stats` / `timeseries.rs::record` 一致）：
  `stats.current_pps` 是每秒处理的**总**包数（入站 = 放行 + 丢弃 + 挑战应答），`current_dps` 是每秒丢弃；
  时序点里的 `pps` 是每秒**放行**包数、`dps` 是每秒丢弃，入站 = `pps + dps`。
  拦截率：瞬时 = `current_dps / current_pps`，窗口 = `Σdps / (Σpps + Σdps)`。
  `tcp_rst_sent` 是丢弃后回 RST 的应答数，不计入「拦截原因构成」（会重复计数），只在 CSV 单独一列。
  「防护有效性」里补一行「未归因」= 累计丢弃 − 各模块计数器之和（端口 ACL 等没有独立计数器的规则），各行之和等于累计丢弃。

导航按任务分 4 组（指挥 / 调查 / 拦截 / 平台），页面骨架统一为
「标签页 + 工具条 + 批量条 + 表格 + 详情面板」，信息架构说明见
`design/console-v3/IA.md`。

## 截图

```bash
# 需要本机 Chrome/Edge；file:// 打开时自动使用 mock 数据
"C:\Program Files\Google\Chrome\Application\chrome.exe" \
  --headless=new --disable-gpu --window-size=1600,1050 --virtual-time-budget=4000 \
  --screenshot=design-preview/v2-overview.png \
  "file:///<abs>/console/dist/index.html#/overview"
```

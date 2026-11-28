# 控制台功能接线审计（2026-11-28）

所有页面动作要么命中真实 API，要么是纯前端展示。下表由
`client.ts` 的 30 个请求路径与 `xuanarmor/src/web.rs` 的 34 条路由逐条比对得出，
并用 `console/scripts/wiring.mjs`（31 项断言）在测试机上验证。

## 本轮修掉的断线

| 问题 | 现象 | 处理 |
|---|---|---|
| 新增/编辑防护项目 | `ModalDialog` 的 `project` 分支只弹 toast，**不落库** | 改为组装 `ProtectionProject` → `api.projects()` 合并 → `api.saveProjects()` |
| 端口 ACL 弹窗 | `port-acl` 分支只提示"请在列表中保存"，且**没有任何调用方** | 删除死分支（ACL 已在规则页内联编辑 + 保存） |
| 节点详情按钮 | 节点页「详情」无 `@click`，点击无反应 | 换成「复制地址」真实动作（节点无独立详情接口） |
| 切换页面后抽屉残留 | 对象抽屉盖住新页面工具条（wiring 实际被拦截） | `App.vue` 监听路由变化关闭抽屉 |

## 功能 → 接口 → 断言

| 页面 | 动作 | 接口 | 断言 |
|---|---|---|---|
| 总览 | 时间范围 / 待办动作 / 模块开关 / IP 抽屉 | /api/stats, /api/metrics/series, /api/map-usage, /api/hub/status, /api/protection-modules | overview, map-usage |
| 分析 | 短窗口 / 7d·30d / 导出 CSV | /api/metrics/series, **/api/metrics/rollup**, /api/attack-events | analytics, metrics-rollup, analytics-long-range |
| 攻击事件 | 筛选 / 就地封禁·加白 / 批量 / 深链 | /api/attack-events, /api/blacklist, /api/whitelist | attacks, attacks-deeplink, attacks-inline-actions |
| 包日志 | 分页 / IP 过滤 | /api/packets | packets |
| 审计日志 | 查询 / 校验哈希链 | /api/audit, /api/audit/verify | audit, audit-verify |
| 名单 | 黑名单增删 / 白名单 / GeoIP 保存 | /api/blacklist, /api/whitelist, /api/config, /api/geoip/reload | lists, lists-whitelist, lists-geoip |
| 规则 | 端口 ACL 编辑保存 / L7 指纹 | /api/port-acl, /api/l7-patterns | rules, rules-acl-value, rules-l7 |
| 编排 | 模块开关 / 项目新增·编辑·删除 | /api/protection-modules, /api/protection-projects | orchestrate, orchestrate-projects |
| 节点 | 同步 / 复制地址 | /api/hub/status, /api/hub/proxy/nodes | nodes |
| 设置 | 参数保存 / Token / 通知 / 外观 | /api/config, /api/tokens, /api/notify*, localStorage | settings, palette-switch |
| 全局 | ⌘K 搜对象 / g 前缀 / 时间范围 / 主题 | —（前端） | key-goto, range-url, range-shared, palette-default |

## 2026-11-28 补齐（原「仍未接后端的两类」已关闭）

| 缺口 | 处理 |
|---|---|
| 防护项目改名 | 后端补 `enabled` 字段并校验名称唯一；前端按**原名称**定位条目，改名是就地替换并提示「已重命名」，重名在入口拒绝 |
| 防护项目开关 | 后端此前没有 `enabled` 字段，前端开关被 serde 静默丢弃；现在写入数据面时跳过停用项目 |
| 威胁情报 feed 列表 | 新增 `GET /api/threat-intel`（配置 + 进程内同步状态），名单页新增「情报源」标签页与「同步全部」 |

回归用例：`test_validate_projects_rejects_duplicate_names`；wiring 新增 `threat-intel`、`lists-feeds` 两项。
# 测试脚本索引

XuanArmor 的集成测试全部是 **root + Linux netns** 的 shell 脚本（eBPF 无法在用户态
"单测"里加载），仓库里不存在也不需要 `assert!(true)` 形式的 Rust 集成测试占位
（原 `tests/integration_tests.rs` 不属于任何 crate、永远不会被 `cargo test` 编译，
已于 2026-11 删除 —— 审阅问题 P1-8）。

## CI 覆盖（.github/workflows/ci.yml）

| 脚本 | 覆盖内容 | CI job |
|---|---|---|
| `netns_test.sh` | 黑名单 / 速率限制 / SYN·UDP·ICMP Flood / L7 / RST / 热加载 / GeoIP / 分片 / 防护项目 / 连接跟踪 | integration-tests（3 个 Ubuntu 版本） |
| `syn_proxy_options_test.sh` | 带 TCP 选项的 SYN 兜底丢弃 | integration-tests |
| `api_control_test.sh` | 上游编排 API（策略下发、事件游标、多 Token、OpenAPI） | integration-extended |
| `blacklist_reason_test.sh` | 黑名单原因链 / `dport_grouping` 计数维度 | integration-extended |
| `v050_features_test.sh` | v0.5.0 特性（soft/hard 限速、端口聚合限速、map-usage、审计链） | integration-extended |
| `xdp_state_test.sh` | XDP 挂载状态、pin、自动重挂 | integration-extended |
| `upgrade_test.sh` | 平滑升级 / 回滚 / `/ready` 健康检查 | integration-extended |
| `full_attack_test.sh` | 完整攻防场景 | integration-extended |
| `hub_node_test.sh` | Hub-Node 端到端（策略推拉、规则包、代理） | integration-extended |
| `stress_local.sh` | 混合洪水 soak + 黑名单 map 饱和（CI 用 `DURATION=30`） | integration-extended |

## 本地运行

```bash
sudo bash tests/netns_test.sh                 # 自动构建
sudo SKIP_BUILD=1 bash tests/netns_test.sh    # 复用已构建产物
```

## 排障

原先 10 个 `tests/debug_*.sh`（约 670 行，只打印现场、不做任何断言）和
`tests/remote/{api_verify,h3_debug}.sh` 已删除（审阅问题 P2-20）：它们被当成"测试"运行
却永远不会失败，场景也已由 `netns_test.sh` / `api_control_test.sh` 覆盖。
需要现场数据时用：

```bash
xuanarmor tui                                  # 终端实时面板
curl -s localhost:8720/api/stats | jq .        # 统计快照
curl -s localhost:8720/api/attack-events | jq .# 最近攻击事件
sudo SKIP_BUILD=1 bash tests/netns_test.sh     # 可复用的端到端场景
```

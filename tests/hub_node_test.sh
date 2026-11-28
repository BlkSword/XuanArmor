#!/bin/bash
set -e

if [ "$EUID" -ne 0 ]; then
    echo "Please run as root"
    exit 1
fi

if [ -z "${CARGO:-}" ]; then
    if command -v cargo >/dev/null 2>&1; then
        CARGO="$(command -v cargo)"
    elif [ -x "$HOME/.cargo/bin/cargo" ]; then
        CARGO="$HOME/.cargo/bin/cargo"
    elif [ -x /root/.cargo/bin/cargo ]; then
        CARGO=/root/.cargo/bin/cargo
    else
        echo "FAIL: cargo not found (set CARGO=/path/to/cargo)"
        exit 1
    fi
fi
EBPF_TOOLCHAIN="${XUANARMOR_EBPF_TOOLCHAIN:-nightly-2026-07-31}"
export PATH="$(dirname "$CARGO"):$PATH"

cd "$(dirname "$0")/.."

if [ -z "$SKIP_BUILD" ]; then
    echo "=== Building XuanArmor + Hub ==="
    "$CARGO" +"$EBPF_TOOLCHAIN" build --package xuanarmor-ebpf --target bpfel-unknown-none -Z build-std=core --release -q
    "$CARGO" build --package xuanarmor --target x86_64-unknown-linux-musl --release -q
    "$CARGO" build --package xuanarmor-hub --release -q
fi

# 允许 SKIP_BUILD=1 跳过主二进制构建，但 Hub 二进制是测试必需项：
# 缺失时只补建 Hub，避免直接 cp 失败（CI/本机重复跑测试时很常见）。
if [ -n "$SKIP_BUILD" ] && [ ! -x "target/release/xuanarmor-hub" ]; then
    echo "=== SKIP_BUILD=1 但缺少 Hub 二进制，补建 xuanarmor-hub ==="
    "$CARGO" build --package xuanarmor-hub --release -q
fi

# 只清理本测试使用的 /tmp 二进制对应进程，避免误伤宿主机上的生产实例
pkill -9 -f '^/tmp/xuanarmor( |$)' 2>/dev/null || true
pkill -9 -f '^/tmp/xuanarmor-hub( |$)' 2>/dev/null || true
sleep 0.5

rm -f /tmp/xuanarmor /tmp/xuanarmor.ebpf /tmp/xuanarmor-hub
cp "target/x86_64-unknown-linux-musl/release/xuanarmor" /tmp/xuanarmor
cp "target/bpfel-unknown-none/release/xuanarmor" /tmp/xuanarmor.ebpf
cp "target/release/xuanarmor-hub" /tmp/xuanarmor-hub

HUB_TOKEN="hub-token"
NODE_TOKEN="node-token"
NODE_NAME="test-node"
HUB_STORE="/tmp/hub-test.redb"
NODE_STORE="/tmp/node-test.redb"
HUB_LOG="/tmp/hub-test.log"
NODE_LOG="/tmp/node-test.log"
CFG="/tmp/hub-node-cfg.toml"
NODE_TOKENS="/tmp/hub-node-tokens"

# 清理上次失败的持久化数据，避免跨测试污染
rm -f "$HUB_STORE" "$NODE_STORE" "$HUB_LOG" "$NODE_LOG" "$CFG" "$NODE_TOKENS"
echo "test-node:$NODE_TOKEN" > "$NODE_TOKENS"

TEST_PASSED=0
cleanup() {
    kill $XUANARMOR_PID $HUB_PID 2>/dev/null || true
    wait $XUANARMOR_PID $HUB_PID 2>/dev/null || true
    ip netns del xuanarmor-client 2>/dev/null || true
    ip netns del xuanarmor-server 2>/dev/null || true
    ip link del veth-server 2>/dev/null || true
    if [ "$TEST_PASSED" -eq 1 ]; then
        rm -f "$HUB_STORE" "$NODE_STORE" "$HUB_LOG" "$NODE_LOG" "$CFG" "$NODE_TOKENS"
    else
        echo "(logs preserved: $HUB_LOG $NODE_LOG)"
    fi
}
trap cleanup EXIT

ip netns del xuanarmor-client 2>/dev/null || true
ip netns del xuanarmor-server 2>/dev/null || true
ip link del veth-server 2>/dev/null || true

ip netns add xuanarmor-server
ip netns add xuanarmor-client
ip link add veth-server type veth peer name veth-client
ip link set veth-server netns xuanarmor-server
ip link set veth-client netns xuanarmor-client
ip -n xuanarmor-server addr add 10.0.0.1/24 dev veth-server
ip -n xuanarmor-client addr add 10.0.0.2/24 dev veth-client
ip -n xuanarmor-server link set veth-server up
ip -n xuanarmor-client link set veth-client up
ip -n xuanarmor-server link set lo up
ip -n xuanarmor-client link set lo up

# extra source IP for peer-policy test
ip -n xuanarmor-client addr add 10.0.0.3/24 dev veth-client

cat > "$CFG" <<EOF
interface = "veth-server"
log_level = "info"
whitelist = ["10.0.0.1/32"]
blacklist = []
api_token = "$NODE_TOKEN"
store_path = "$NODE_STORE"

[rate_limit]
enabled = true
threshold = 5
tick_ms = 100
decay_num = 7
decay_den = 8
block_duration_s = 5

[syn_proxy]
enabled = false

[hub]
enabled = true
urls = ["http://10.0.0.1:9930"]
node_name = "$NODE_NAME"
token = "$HUB_TOKEN"
sync_pull_interval_s = 3
sync_push_interval_s = 3
push_min_hit_count = 1
push_min_trust = 1000
sync_rules_enabled = true
sync_rules_interval_s = 5

[trust_score]
enabled = false
EOF

echo "=== Starting Hub ==="
ip netns exec xuanarmor-server /tmp/xuanarmor-hub \
    --bind 0.0.0.0:9930 \
    --token "$HUB_TOKEN" \
    --node-tokens-file "$NODE_TOKENS" \
    --store-path "$HUB_STORE" > "$HUB_LOG" 2>&1 &
HUB_PID=$!
sleep 1

echo "=== Starting XuanArmor node ==="
ip netns exec xuanarmor-server /tmp/xuanarmor start --config "$CFG" > "$NODE_LOG" 2>&1 &
XUANARMOR_PID=$!
sleep 3

wait_for() {
    local desc="$1"
    local timeout_s="$2"
    shift 2
    local i
    for (( i=0; i<timeout_s*2; i++ )); do
        if eval "$@" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    echo "TIMEOUT: $desc"
    return 1
}

hub_curl() {
    local path="$1"
    shift
    ip netns exec xuanarmor-server curl -s -H "Authorization: Bearer $HUB_TOKEN" "$@" "http://10.0.0.1:9930$path"
}

node_curl() {
    local path="$1"
    shift
    ip netns exec xuanarmor-server curl -s -H "Authorization: Bearer $NODE_TOKEN" "$@" "http://10.0.0.1:8720$path"
}

proxy_curl() {
    local path="$1"
    shift
    node_curl "/api/hub/proxy$path" "$@"
}

echo "=== Test H1: node connects to Hub ==="
wait_for "hub status connected" 10 "node_curl /api/hub/status | jq -e '.connected == true'"
node_curl /api/hub/status | jq .

echo "=== Test H2: node heartbeat visible on Hub ==="
wait_for "node registered on hub" 10 "hub_curl /api/v1/nodes | jq -e '.nodes[] | select(.name == \"$NODE_NAME\")'"
hub_curl /api/v1/nodes | jq .

echo "=== Test H3: local rate-limit block is pushed to Hub ==="
if ! ip netns exec xuanarmor-client ping -c 1 -W 2 10.0.0.1 >/dev/null 2>&1; then
    echo "FAIL: baseline ping failed"
    exit 1
fi
ip netns exec xuanarmor-client ping -c 20 -i 0.001 -W 2 10.0.0.1 >/dev/null 2>&1 || true
sleep 1
if ip netns exec xuanarmor-client ping -c 2 -W 2 10.0.0.1 >/dev/null 2>&1; then
    echo "FAIL: rate limit did not block 10.0.0.2"
    exit 1
fi

echo "waiting for node to push policy to Hub..."
wait_for "policy for 10.0.0.2 on Hub" 15 "hub_curl '/api/v1/policies?since=0&limit=100' | jq -e '[.policies[] | select(.ip.addr == [0,0,0,0,0,0,0,0,0,0,0,0,10,0,0,2])] | length > 0'"
hub_curl '/api/v1/policies?since=0&limit=100' | jq .

echo "=== Test H4: Hub policy also visible through node proxy ==="
proxy_curl '/policies?since=0&limit=100' | jq -e '[.policies[] | select(.ip.addr == [0,0,0,0,0,0,0,0,0,0,0,0,10,0,0,2])] | length > 0'

echo "=== Test H5: peer policy from Hub is pulled and applied by node ==="
PEER_IP='{"family":4,"addr":[0,0,0,0,0,0,0,0,0,0,0,0,10,0,0,3],"padding":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}'
hub_curl /api/v1/policies -X POST -H "Content-Type: application/json" -d "{\"node_name\":\"peer-node\",\"policies\":[{\"ip\":$PEER_IP,\"reason\":2,\"hit_count\":100,\"trust_score\":0,\"blocked_until_ns\":0,\"ttl_s\":300}]}" | jq .

echo "waiting for node to pull peer policy..."
wait_for "10.0.0.3 blocked by node" 10 "! ip netns exec xuanarmor-client ping -c 1 -W 2 -I 10.0.0.3 10.0.0.1 >/dev/null 2>&1"
echo "PASS: peer policy blocked 10.0.0.3"

echo "=== Test H6: Hub DELETE unblocks peer policy on node ==="
hub_curl /api/v1/policies -X DELETE -H "Content-Type: application/json" -d "{\"node_name\":\"admin\",\"ips\":[$PEER_IP]}" | jq .

echo "waiting for tombstone to propagate..."
wait_for "10.0.0.3 unblocked" 10 "ip netns exec xuanarmor-client ping -c 1 -W 2 -I 10.0.0.3 10.0.0.1 >/dev/null 2>&1"
echo "PASS: Hub delete unblocked 10.0.0.3"

echo "=== Test H7: Hub rules (ACL/L7/projects) sync to node ==="
NOW_NS=$(date +%s%N)
hub_curl /api/v1/rules -X POST -H "Content-Type: application/json" -d "{\"port_acl\":[{\"protocol\":\"tcp\",\"dport\":\"9999\",\"action\":\"drop\"}],\"l7_patterns\":[{\"pattern\":\"EVIL\"}],\"protection_projects\":[{\"name\":\"hub-test\",\"protocol\":\"tcp\",\"dport\":\"9999\",\"target_ips\":[\"10.0.0.1/32\"],\"enabled_modules\":[\"syn_flood\"],\"action\":\"defend\"}],\"updated_at_ns\":$NOW_NS}" | jq .

echo "waiting for rules to sync to node..."
wait_for "port_acl synced" 10 "node_curl /api/port-acl | jq -e '.items[] | select(.protocol == \"tcp\" and .dport == \"9999\" and .action == \"drop\")'"
wait_for "l7_patterns synced" 10 "node_curl /api/l7-patterns | jq -e '.patterns[] | select(.pattern == \"EVIL\")'"
wait_for "protection_projects synced" 10 "node_curl /api/protection-projects | jq -e '.projects[] | select(.name == \"hub-test\")'"
echo "PASS: Hub rules synced to node"

echo "=== Test H8: Hub Dashboard and Node cluster page are served ==="
# 旧写法三行都带 `|| true`，等于没有任何断言（审阅问题 P1-11）：
# 页面 500 或资源缺失时脚本仍然打印 PASS。这里改为真实失败退出。
node_curl / | grep -q "集群节点" || { echo "FAIL: 节点控制台未返回集群节点页面"; exit 1; }
hub_curl / | grep -q "XuanArmor Hub" || { echo "FAIL: Hub 控制台页面异常"; exit 1; }
hub_curl /login | grep -q "Hub Token" || { echo "FAIL: Hub 登录页异常"; exit 1; }
echo "PASS: dashboards served"

TEST_PASSED=1
echo "=== All Hub-Node integration tests passed ==="

#!/bin/bash
# XuanArmor 一键安装脚本（国内加速版）
#
# 这只是一层壳：设置 GitHub 下载加速前缀后转调 scripts/install.sh。
# 安装逻辑只有 install.sh 一份（审阅问题 P2-19：原先是两份 780 行脚本，
# 仅差 22 行，改一处漏一处）。
#
# 用法：
#   curl -fsSL https://gh-proxy.org/https://raw.githubusercontent.com/BlkSword/XuanArmor/main/scripts/install-cn.sh | sudo bash
#   sudo bash scripts/install-cn.sh --build
#
# 加速站可用 XUANARMOR_GH_PROXY 覆盖（默认 https://gh-proxy.org/）。
set -e

if [ -z "${XUANARMOR_GH_PROXY:-}" ]; then
    export XUANARMOR_GH_PROXY="https://gh-proxy.org/"
fi
GH_PROXY="${XUANARMOR_GH_PROXY%/}/"
REPO="${XUANARMOR_REPO:-BlkSword/XuanArmor}"

# 本地源码安装：直接执行同目录的 install.sh（保留参数）。
SELF="${BASH_SOURCE[0]:-$0}"
SELF_DIR=""
if [ -f "$SELF" ]; then
    SELF_DIR="$(cd "$(dirname "$SELF")" 2>/dev/null && pwd || true)"
fi
if [ -n "$SELF_DIR" ] && [ -f "$SELF_DIR/install.sh" ]; then
    exec bash "$SELF_DIR/install.sh" "$@"
fi

# 管道安装（curl | bash）：通过加速站拉取 install.sh 后执行。
TMP="$(mktemp /tmp/xuanarmor-install.XXXXXX.sh)"
trap 'rm -f "$TMP"' EXIT
echo "==> 通过 ${GH_PROXY} 获取 install.sh"
curl -fsSL --max-time 30 "${GH_PROXY}https://raw.githubusercontent.com/${REPO}/main/scripts/install.sh" -o "$TMP"
bash "$TMP" "$@"

#!/bin/bash
# XuanArmor 卸载脚本
#
# 用法：
#   sudo bash scripts/uninstall.sh             # 交互式；默认保留配置与数据
#   sudo bash scripts/uninstall.sh --yes        # 非交互；保留配置与数据
#   sudo bash scripts/uninstall.sh --purge      # 非交互；连配置/规则库/审计日志一起删除
#
# 修复审阅问题 P2-19：旧脚本只有 17 行，既不 detach pinned XDP
# （[xdp].persist_link=true 时进程退出后程序仍在过滤，卸载后网络行为与预期不符），
# 也不处理 Hub 二进制/systemd 单元，更不会清理 /var/lib/xuanarmor 数据。
set -e

PURGE=0
ASSUME_YES=0
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=1; ASSUME_YES=1 ;;
        -y|--yes) ASSUME_YES=1 ;;
        -h|--help)
            sed -n '2,10p' "$0" 2>/dev/null || true
            exit 0
            ;;
        *)
            echo "未知参数: $arg（支持 --purge / --yes / --help）"
            exit 2
            ;;
    esac
done

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "请以 root 运行：sudo bash scripts/uninstall.sh"
    exit 1
fi

CONFIG_DIR="/etc/xuanarmor"
DATA_DIRS="/var/lib/xuanarmor /var/lib/xuanarmor-hub"
LOG_DIR="/var/log/xuanarmor"

echo "==> 停止并禁用服务"
systemctl stop xuanarmor xuanarmor-hub 2>/dev/null || true
systemctl disable xuanarmor xuanarmor-hub 2>/dev/null || true

echo "==> 摘除 pinned XDP 挂载（persist_link 默认 true）"
if command -v xuanarmor >/dev/null 2>&1; then
    if xuanarmor detach --config "${CONFIG_DIR}/config.toml" 2>/dev/null; then
        echo "  已 detach"
    else
        echo "  detach 失败（配置缺失或网卡已不存在），继续清理"
    fi
else
    echo "  xuanarmor 不在 PATH 中，跳过 detach"
fi
# 兜底：直接清掉 pin 文件（bpffs 与回退目录）。link 本身随 pin 移除而释放。
rm -f /sys/fs/bpf/xuanarmor_xdp_link /run/xuanarmor-bpf/xuanarmor_xdp_link 2>/dev/null || true

echo "==> 移除 systemd 单元"
rm -f /etc/systemd/system/xuanarmor.service /etc/systemd/system/xuanarmor-hub.service
systemctl daemon-reload

echo "==> 移除二进制"
rm -f /usr/local/bin/xuanarmor /usr/local/bin/xuanarmor-hub

echo "==> 清理数据"
if [ "$PURGE" = "1" ]; then
    rm -rf "$CONFIG_DIR" $DATA_DIRS "$LOG_DIR"
    echo "  已删除：$CONFIG_DIR $DATA_DIRS $LOG_DIR"
else
    KEEP=1
    if [ "$ASSUME_YES" != "1" ]; then
        echo "  配置/规则库/审计日志默认保留（含 /etc/xuanarmor、/var/lib/xuanarmor、$LOG_DIR）。"
        printf "  是否一并删除？[y/N] "
        read -r answer
        case "$answer" in
            y|Y) KEEP=0 ;;
        esac
    fi
    if [ "$KEEP" = "1" ]; then
        echo "  已保留：$CONFIG_DIR $DATA_DIRS $LOG_DIR（彻底删除请用 --purge）"
    else
        rm -rf "$CONFIG_DIR" $DATA_DIRS "$LOG_DIR"
        echo "  已删除：$CONFIG_DIR $DATA_DIRS $LOG_DIR"
    fi
fi

echo "✓ XuanArmor 已卸载"

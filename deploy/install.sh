#!/usr/bin/env bash
# Copyright (C) 2026 ZTONET Contributors
# SPDX-License-Identifier: GPL-3.0-or-later
# 原生 Linux 安装 / 升级脚本（兼容 RHEL / CentOS Stream / Rocky / AlmaLinux / openSUSE / SLES / Debian / Ubuntu）

set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "请使用 root 或 sudo 运行此安装脚本。" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_SRC="${1:-${ROOT_DIR}/ztonet}"

if [[ ! -x "${BIN_SRC}" ]]; then
  echo "未找到可执行的 ztonet 二进制文件：${BIN_SRC}" >&2
  echo "请先在项目根目录执行 'make build'，或通过参数传入二进制路径：sudo $0 /path/to/ztonet" >&2
  exit 1
fi

echo "==> 安装 ZTONET 单二进制至 /usr/local/bin/ztonet"
install -d -m 0750 /var/lib/ztonet /var/lib/ztonet/backups /etc/ztonet
if systemctl is-active --quiet ztonet.service 2>/dev/null; then
  echo "==> 停止运行中的 ztonet 服务以完成升级"
  systemctl stop ztonet.service
fi

install -m 0755 "${BIN_SRC}" /usr/local/bin/ztonet

if [[ ! -f /etc/ztonet/ztonet.env ]]; then
  echo "==> 创建默认配置文件 /etc/ztonet/ztonet.env"
  install -m 0600 "${SCRIPT_DIR}/ztonet.env.example" /etc/ztonet/ztonet.env
else
  echo "==> 保留已有配置文件 /etc/ztonet/ztonet.env"
fi

echo "==> 注册并启用 systemd 服务 ztonet.service"
install -m 0644 "${SCRIPT_DIR}/ztonet.service" /etc/systemd/system/ztonet.service
systemctl daemon-reload
systemctl enable --now ztonet.service

sleep 1
systemctl --no-pager --full status ztonet.service || true

echo ""
echo "ZTONET 原生部署完成！"
echo "  配置文件：/etc/ztonet/ztonet.env"
echo "  数据目录：/var/lib/ztonet"
echo "  默认地址：http://$(hostname -I 2>/dev/null | awk '{print $1}'):3000"
echo "  首次访问将引导创建系统唯一超级管理员账号。"

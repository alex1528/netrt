#!/bin/bash

# ================= 配置区 =================
APP_NAME="netrt"
VERSION="1.1.5"
ARCH="amd64"
PKG_DIR="${APP_NAME}_v${VERSION}_${ARCH}"

# 路径定义
BIN_TARGET="usr/sbin/$APP_NAME"
CONF_TARGET="etc/netrt/config.yaml"
SERVICE_TARGET="etc/systemd/system/$APP_NAME.service"
# ==========================================

echo -e "\033[32m>>> 开始构建 Debian 软件包: $PKG_DIR ...\033[0m"

# 1. 环境准备
rm -rf "$PKG_DIR"
mkdir -p "$PKG_DIR/DEBIAN"
mkdir -p "$PKG_DIR/etc/netrt"
mkdir -p "$PKG_DIR/etc/systemd/system"
mkdir -p "$PKG_DIR/usr/sbin"
mkdir -p "$PKG_DIR/var/log"
mkdir -p "$PKG_DIR/var/cache/netrt"
mkdir -p "$PKG_DIR/usr/share/doc/netrt"

# 2. 编译 Go 程序
echo "正在编译 Go 源码..."
go build -o "$PKG_DIR/$BIN_TARGET" main.go
if [ $? -ne 0 ]; then
    echo -e "\033[31m编译失败！\033[0m"
    exit 1
fi

# 3. 准备配置文件模版
cat <<'EOF' > "$PKG_DIR/$CONF_TARGET"
# ================= 全局路由配置 =================
# ================= 故障探测配置 =================
detect:
  # 探测逻辑总开关（未配置默认启用；设为 false 时完全跳过探测与路由切换）
  enabled: true
  # 探测间隔（秒）
  interval_secs: 180
  # 探测目的IP列表
  dest_ips:
    - "119.29.29.29"
    - "223.5.5.5"
    - "223.6.6.6"
    - "180.76.76.76"
    - "8.8.8.8"
    - "8.8.4.4"
  # 探测协议：tcp / udp / icmp
  probe_protocol: "udp"
  # 默认网关及路由切换开关（默认启用）
  route_switch_enabled: true
  # 探测端口（tcp/udp 使用）
  probe_port: 53
  # tcp 分组探测（可选）：按 ISP 名称强制分组，不再依赖 CIDR 判定
  cn_probe_isps:
    - "ctc"
    - "cmc"
  intl_probe_isps:
    - "defaultrt"
  cn_probe_domains:
    - "dns.alidns.com"
    - "doh.pub"
  intl_probe_domains:
    - "one.one.one.one"
    - "dns.google"
  # 判定出口存活的最低成功探测数（dest_ips 中至少几个通）
  min_alive: 1
  # 探测超时（秒）
  timeout_secs: 3

# ================= 同步策略 =================
sync:
  interval_hours: 1    # 同步间隔小时数 (原 SYNC_INTERVAL_HOURS)
  jitter_secs: 600     # 随机抖动范围秒数 (原 RANDOM_JITTER_SECS)

# ================= 策略规则 =================
policy:
  isp_rule_priority: 1000   # ISP from 规则起始优先级，第 N 个 ISP 用 1000+N-1（isps[].priority 可单独指定）
  bypass_connected: true    # 直连网段（内网/VPN/Docker 网桥等）走 main 表（未配置默认启用）
  bypass_priority: 500      # 直连绕行规则优先级，须小于 ISP 规则优先级；该优先级上的 to <网段> lookup main 规则由 netrt 管理
  bypass_exclude: []        # 不做直连绕行的网段（CIDR 列表）

# ================= 多组特殊目标路由（新版配置） =================
# 每组支持静态 targets 与远程 targets_url（可共存，自动合并去重）
# targets_url 支持 Linux route-add 与 MikroTik 地址列表两种格式，下载失败自动降级本地缓存
special_target_routes:
  - name: "group01"
    enabled: true
    gateway: "36.154.11.65"
    targets:
      - "36.154.11.153"
    # targets_url: "http://example.com/list/group01.rsc"
  - name: "group02"
    enabled: true
    gateway: "112.82.212.161"
    targets:
      - "112.82.241.55"
    # targets_url: "http://example.com/list/group02.rsc"
  - name: "group03"
    enabled: true
    gateway: "61.160.245.65"
    targets:
      - "61.160.249.55"
    # targets_url: "http://example.com/list/group03.rsc"

# ================= 旧版单组特殊路由（已废弃，建议使用 special_target_routes） =================
# special_targets_enabled: false
# gateway: "1.1.1.1"
# targets:
#   - "11.11.11.11"
#   - "12.12.12.0/24"

# ================= 多线ISP配置 =================
isps:
  - name: "defaultrt"
    gateway: "192.168.0.1"
    table: "defaultrt"
    src_ip: "192.168.0.100"
    sync_to_main: false

  - name: "ctc"
    gateway: "2.2.2.2"
    table: "ctc"
    src_ip: "2.2.2.100"   # 建议显式固定，避免多 ISP 自动探测收敛到同一 src_ip
    # priority: 1001      # 可选：from 规则固定优先级（未配置按 policy.isp_rule_priority + 序号）
    remote_url: "http://ros.tcp5.com/list/telecom_latest.rsc"
    sync_to_main: true

  - name: "cuc"
    gateway: "3.3.3.3"
    table: "cuc"
    src_ip: "3.3.3.100"   # 建议显式固定
    remote_url: "http://ros.tcp5.com/list/unicom_latest.rsc"
    sync_to_main: true

  - name: "cmc"
    gateway: "4.4.4.4"
    table: "cmc"
    src_ip: "4.4.4.100"   # 建议显式固定
    remote_url: "http://ros.tcp5.com/list/mobile_latest.rsc"
    sync_to_main: true

  - name: "cnt"
    gateway: "5.5.5.5"
    table: "cnt"
    src_ip: "5.5.5.100"   # 建议显式固定
    remote_url: "http://ros.tcp5.com/list/cernet_latest.rsc"
    sync_to_main: true

#  - name: "other"
#    gateway: "6.6.6.6"
#    table: "other"
#    remote_url: "http://ros.tcp5.com/list/other_latest.rsc"
#    sync_to_main: true

#  - name: "china"
#    gateway: "7.7.7.7"
#    table: "china"
#    remote_url: "http://ros.tcp5.com/list/all_china_latest.rsc"
#    sync_to_main: true
EOF

# 4. 准备 Systemd 服务文件
cat <<EOF > "$PKG_DIR/$SERVICE_TARGET"
[Unit]
Description=NetRoute Manager Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/$BIN_TARGET
Restart=always
RestartSec=15
StandardOutput=append:/var/log/$APP_NAME.log
StandardError=inherit

[Install]
WantedBy=multi-user.target
EOF

# 5. 写入 README.md 到包内
cat <<'EOF' > "$PKG_DIR/usr/share/doc/netrt/README.md"
# netrt 网络路由管理说明

本工具支持从远程 URL 自动获取并更新路由，兼容以下内容格式：

### 1. 传统 Linux 格式
`route add -net 223.252.221.0/24 gw DESTGW`（网段）
`route add -host 1.2.3.4 gw DESTGW`（单主机，自动补 /32）

### 2. MikroTik 地址池格式
`add address=223.252.214.0/23 list=List_ChinaTelecom`

### 核心机制
- **幂等更新**: 使用 `ip route replace`，不匹配则修正。
- **差量同步**: ISP 表不再整表 flush，默认路由与远程路由先比对再增删；远程拉取失败时保留现有路由。
- **固定规则优先级**: ISP from 规则默认 1000 起（第 N 个 ISP 用 1000+N-1），先加后删迁移旧规则。
- **直连网段绕行**: 自动添加 `to <直连网段> lookup main`（默认优先级 500），可用 policy.bypass_connected 关闭。
- **自动适配**: 安装时自动将本地网卡 IP 写入 `src_ip` 字段。
- **安全备份**: 更新前将旧路由备份至 `/tmp/rt_bak_*.txt`。
- **下载重试**: 远程路由列表下载失败时自动重试3次（间隔10秒）。
- **本地缓存降级**: 下载成功后缓存至 \`/var/cache/netrt/\`，网络不可用时自动使用缓存。
- **路由去重**: 同一 CIDR 前缀不会重复写入主路由表。
- **默认网关智能跳过**: ISP 网关与系统默认网关相同时，不添加冗余主表路由。
- **路由看门狗**: 每5分钟精确检查各 ISP 表默认路由与固定优先级规则，缺失时自动重载，并跟进直连网段变化。
EOF

# 6. 写入 DEBIAN/control
cat <<EOF > "$PKG_DIR/DEBIAN/control"
Package: $APP_NAME
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCH
Maintainer: lynn<lyt.lu@qq.com>
Description: NetRoute Manager Daemon,兼容 Linux Route 和 RouterOS 地址列表格式
 Automatically syncs routes and manages multi-ISP policy routing.
 支持双重格式自动识别:
 1. Linux route-add 脚本格式 (route add -net ...)
 2. MikroTik RouterOS 导出格式 (add address=... list=...)
 具备自动网卡匹配、策略路由管理及随机更新机制。
EOF

# 6. 写入 DEBIAN/conffiles (保护配置文件不被覆盖)
cat <<EOF > "$PKG_DIR/DEBIAN/conffiles"
/$CONF_TARGET
/$SERVICE_TARGET
EOF

# 7. 写入 DEBIAN/postinst (包含复杂多 ISP 适配逻辑)
cat <<'EOF' > "$PKG_DIR/DEBIAN/postinst"
#!/bin/bash
set -e
CONF_FILE="/etc/netrt/config.yaml"
TS=$(date +%Y%m%d%H%M%S)

# ---------- 新配置文件安装逻辑 ----------
# config.yaml 已登记为 conffile：升级时若旧配置被修改过，dpkg 默认保留旧文件，
# 并把包内新版本放为 config.yaml.dpkg-dist。此处强制启用新配置，旧配置自动备份。
install_new_conffile() {
    local NEW=""
    if [ -f "$CONF_FILE.dpkg-dist" ]; then
        NEW="$CONF_FILE.dpkg-dist"
    elif [ -f "$CONF_FILE.dpkg-new" ]; then
        NEW="$CONF_FILE.dpkg-new"
    fi

    if [ -n "$NEW" ]; then
        if [ -f "$CONF_FILE" ]; then
            cp -a "$CONF_FILE" "$CONF_FILE.bak.$TS"
            echo "[netrt] 旧配置已备份至 $CONF_FILE.bak.$TS"
        fi
        mv -f "$NEW" "$CONF_FILE"
        chmod 644 "$CONF_FILE"
        echo "[netrt] 已安装新版配置文件 $CONF_FILE"
    fi

    # 兜底：配置文件缺失时（被误删等），从包内模板恢复不可行，直接告警
    if [ ! -f "$CONF_FILE" ]; then
        echo "[netrt] [错误] 配置文件 $CONF_FILE 不存在，请手动恢复（备份文件：$CONF_FILE.bak.*）"
    fi
}

install_new_conffile

refine_isp_configs() {
    echo "[netrt] 正在执行多 ISP 网络环境自动适配..."
    # 提取 ISP 块中的所有网关 (排除第一行全局网关)
    GATEWAYS=$(grep 'gateway:' "$CONF_FILE" | sed '1d' | awk -F'"' '{print $2}')

    for GW in $GATEWAYS; do
        # 探测到达该网关的本地出口 IP
        LOCAL_IP=$(ip -4 route get "$GW" 2>/dev/null | grep -oP 'src \K[\d.]+')

        if [ -n "$LOCAL_IP" ]; then
            echo "  -> 网关 $GW 匹配本地 IP: $LOCAL_IP"
            # 使用 Perl 跨行匹配修改对应 ISP 块的 src_ip
            perl -i -0777 -pe "s/(gateway:\s*\"$GW\".*?src_ip:\s*\")[^\"]*/\${1}$LOCAL_IP/s" "$CONF_FILE"
        else
            echo "  -> [警告] 无法为网关 $GW 探测到出口地址"
        fi
    done
}

if [ -f "$CONF_FILE" ]; then refine_isp_configs; fi

systemctl daemon-reload
systemctl enable netrt.service
systemctl restart netrt.service
exit 0
EOF

# 8. 写入 DEBIAN/prerm (卸载前停止服务)
cat <<'EOF' > "$PKG_DIR/DEBIAN/prerm"
#!/bin/bash
systemctl stop netrt.service
systemctl disable netrt.service
exit 0
EOF

# 8.1 写入 DEBIAN/postrm (卸载后清理缓存)
cat <<'EOF' > "$PKG_DIR/DEBIAN/postrm"
#!/bin/bash
if [ "$1" = "purge" ]; then
    rm -rf /var/cache/netrt
    rm -rf /etc/netrt
    rm -f /var/log/netrt.log
fi
exit 0
EOF

# 9. 设置权限并打包
chmod 755 "$PKG_DIR/DEBIAN/postinst"
chmod 755 "$PKG_DIR/DEBIAN/prerm"
chmod 755 "$PKG_DIR/DEBIAN/postrm"
echo "正在生成 .deb 安装包..."
dpkg-deb --build "$PKG_DIR"

echo -e "\033[32m>>> 打包完成: ${PKG_DIR}.deb\033[0m"

# netrt

多线 ISP 策略路由管理守护进程，支持远程路由同步、策略路由维护、故障探测与默认路由切换。

## 功能概览

- 多线 ISP 路由同步：定期拉取远程路由并写入各 ISP 专用表
- 策略路由维护：自动维护 `ip rule`，ISP 的 `from` 规则使用固定优先级（默认 1000 起），先加后删迁移旧规则并清理重复规则
- 直连网段绕行：自动为本机直连网段（内网、VPN、Docker 网桥等）添加 `to <网段> lookup main`（默认优先级 500），避免用 ISP 源地址访问直连网段时被 ISP 表带到公网网关
- 差量同步：ISP 表不再整表 flush，默认路由与远程路由先比对再增删，只改变化的部分；远程拉取失败时保留现有路由
- 故障探测切换：默认出口故障时自动切换可用出口
- 主表同步去重：同一 CIDR 前缀不会重复写入主表
- 默认网关智能跳过：ISP 网关等于系统默认网关时，不写冗余主表静态路由
- 路由看门狗：每 5 分钟精确检查各 ISP 表默认路由（`default via <gw> dev <dev> src <src>`）与固定优先级规则（含未配置 `remote_url` 的 ISP），缺失时触发重同步，并跟进直连网段变化
- `rt_tables` 自愈：缺失时自动初始化 `/etc/iproute2/rt_tables`，启动时预注册所有 ISP 表；精简系统下 `ip rule` 输出数字表 ID 时自动兼容匹配
- 多组特殊目标路由：支持配置多个独立的特殊路由组，每组独立开关，`targets` 静态列表与 `targets_url` 远程列表可共存（自动合并去重、重试与缓存降级）
- 策略规则硬约束：同步阶段同一 `src_ip` 只允许绑定一个 `table`，冲突会告警并跳过

## 配置文件

默认路径：`/etc/netrt/config.yaml`

```yaml
# ================= 故障探测配置 =================
detect:
  enabled: true           # 探测逻辑总开关（未配置默认启用，false 时跳过探测与路由切换）
  interval_secs: 180
  dest_ips:
    - "119.29.29.29"
    - "223.5.5.5"
    - "8.8.8.8"
  probe_protocol: "udp"  # tcp / udp / icmp
  route_switch_enabled: true  # 默认网关及路由切换开关（默认启用）
  probe_port: 53
  cn_probe_isps:          # 仅 tcp 生效：强制走大陆域名组的 ISP 名称
    - "ctc"
    - "cmc"
  intl_probe_isps:        # 仅 tcp 生效：强制走海外域名组的 ISP 名称
    - "defaultrt"
  cn_probe_domains:       # 仅 tcp 生效：大陆域名组
    - "dns.alidns.com"
    - "doh.pub"
  intl_probe_domains:     # 仅 tcp 生效：海外域名组
    - "one.one.one.one"
    - "dns.google"
  min_alive: 1
  timeout_secs: 3

# ================= 同步策略 =================
sync:
  interval_hours: 1
  jitter_secs: 600

# ================= 策略规则 =================
policy:
  isp_rule_priority: 1000   # ISP from 规则起始优先级，第 N 个 ISP 用 1000+N-1（isps[].priority 可单独指定）
  bypass_connected: true    # 直连网段（内网/VPN/Docker 网桥等）走 main 表（未配置默认启用）
  bypass_priority: 500      # 直连绕行规则优先级，须小于 ISP 规则优先级；该优先级上的 to <网段> lookup main 规则由 netrt 管理
  bypass_exclude: []        # 不做直连绕行的网段（CIDR 列表）

# ================= 多组特殊目标路由 =================
# 每组支持静态 targets 与远程 targets_url（可共存，自动合并去重）
# targets_url 支持 Linux route-add 与 MikroTik 地址列表格式，下载失败自动降级本地缓存
special_target_routes:
  - name: "group01"
    enabled: true
    gateway: "36.154.11.65"
    targets:
      - "36.154.11.153"
    targets_url: "http://example.com/list/group01.rsc"
  - name: "group02"
    enabled: true
    gateway: "112.82.212.161"
    targets:
      - "112.82.241.55"
  - name: "group03"
    enabled: true
    gateway: "61.160.245.65"
    targets_url: "http://example.com/list/group03.rsc"

# ================= 多线 ISP 配置 =================
isps:
  - name: "defaultrt"
    gateway: "192.168.0.1"
    table: "defaultrt"
    src_ip: "192.168.0.100"
    sync_to_main: false

  - name: "ctc"
    gateway: "2.2.2.2"
    table: "ctc"
    src_ip: "2.2.2.100"  # 建议显式固定，避免自动探测冲突
    remote_url: "http://example.com/telecom.rsc"
    sync_to_main: true
```

说明：若某个 ISP 未配置 `src_ip`，程序会自动探测；但为避免多 ISP 收敛到同一源地址，建议生产环境为每个 ISP 显式固定 `src_ip`。

### 策略规则优先级布局

数字越小越先匹配。与同机其它脚本共存时的约定：

| 优先级 | 规则 | 维护方 |
| --- | --- | --- |
| 90 / 100 | `to <Docker 网段> lookup main`、`fwmark 0x1/0x1 lookup 201` | docker-eth1-return.sh |
| 101~300 | `fwmark <线路标记> lookup <线路表>` | wg-easy dual-line-route.sh |
| 500 | `to <直连网段> lookup main` | netrt（`policy.bypass_priority`） |
| 1000+ | `from <src_ip> lookup <ISP 表>` | netrt（`policy.isp_rule_priority` / `isps[].priority`） |
| 32766 / 32767 | `lookup main` / `lookup default` | 系统 |

升级后首次同步会把旧的无固定优先级的 `from` 规则迁移到新优先级（先加新规则再删旧规则）。已有更靠前的同网段 `lookup main` 规则（如 Docker 脚本的 90）时，netrt 不再重复添加绕行规则。

## 依赖

- Go 1.21+
- `ip`（iproute2）
- systemd（若使用服务安装）

## 快速构建

```bash
go build -o /usr/sbin/netrt main.go
```

打包：

```bash
bash make_deb.sh
```

## Git Hooks 集成

仓库内置 `.githooks/post-commit`，用于自动递增版本 tag 并同步 `make_deb.sh` 中的 `VERSION`。

### 启用 hooks（克隆后执行一次）

```bash
git config core.hooksPath .githooks
```

### 解决 Windows 下可执行位与换行问题

仓库已提供 `.gitattributes`，强制 `.githooks/*` 与 `*.sh` 使用 LF。

若需要手动设置可执行位，请使用：

```bash
git add --chmod=+x -- .githooks/post-commit
```

### post-commit 行为

- 不执行 `go build .`
- 若当前提交未打语义化版本 tag，则自动创建下一个版本 tag
- 版本从 `v0.0.1` 开始递增，并按“每满 10 进 1”规则进位
- 同步 `make_deb.sh` 的 `VERSION="x.y.z"`

单次跳过：

```bash
SKIP_AUTO_TAG=1 git commit -m "message"
```

## 日志

- 程序日志：`/var/log/netrt.log`
- systemd 查看：

```bash
journalctl -u netrt -f
```

## License

MIT

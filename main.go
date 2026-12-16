package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// ================= 探测配置常量 =================
const (
	DEFAULT_DETECT_INTERVAL = 180 // 默认探测间隔（秒）
	DEFAULT_PROBE_PORT      = 53  // 默认探测端口
	DEFAULT_MIN_ALIVE       = 1   // 默认最低存活数
	DEFAULT_PROBE_TIMEOUT   = 3   // 默认探测超时（秒）
)

// ================= 配置常量 =================
const (
	CONFIG              = "/etc/netrt/config.yaml"
	RT_TABLES           = "/etc/iproute2/rt_tables"
	LOG_FILE            = "/var/log/netrt.log"
	ROUTE_CACHE_DIR     = "/var/cache/netrt"
	DEFAULT_SYNC_HOURS  = 1                // 默认同步间隔（小时）
	DEFAULT_JITTER_SECS = 600              // 默认随机抖动（秒）
	MAX_RETRIES         = 3                // 下载最大重试次数
	RETRY_INTERVAL      = 10 * time.Second // 重试间隔
	WATCHDOG_INTERVAL   = 5 * time.Minute  // 路由看门狗检查间隔
)

// ================= 策略规则优先级常量 =================
// 优先级布局（数字越小越先匹配）：docker-eth1-return.sh 用 90/100，wg-easy dual-line-route.sh 用 101~300，
// 本程序直连绕行规则默认 500，ISP from 规则默认 1000 起（第 N 个 ISP 用 1000+N-1），系统 main/default 为 32766/32767
const (
	DEFAULT_ISP_RULE_PRIORITY = 1000  // ISP from 规则起始优先级
	DEFAULT_BYPASS_PRIORITY   = 500   // 直连网段绕行规则优先级（须小于 ISP 规则优先级）
	MAX_RULE_PRIORITY         = 32765 // 允许使用的最大优先级（32766/32767 为系统 main/default）
)

// ================= 数据结构 =================
type ISPConfig struct {
	Name       string `yaml:"name"`
	Gateway    string `yaml:"gateway"`
	SrcIP      string `yaml:"src_ip"`
	Table      string `yaml:"table"`
	RemoteURL  string `yaml:"remote_url"`
	SyncToMain bool   `yaml:"sync_to_main"`
	Priority   int    `yaml:"priority"` // from 规则优先级（可选，未配置按 policy.isp_rule_priority + 序号）
}

type SyncConfig struct {
	IntervalHours int `yaml:"interval_hours"` // 同步间隔小时数
	JitterSecs    int `yaml:"jitter_secs"`    // 随机抖动范围（秒）
}

// DetectConfig 对应 config.yaml 中的 detect 节
type DetectConfig struct {
	Enabled            *bool    `yaml:"enabled"`              // 探测逻辑总开关（未配置默认启用）
	IntervalSecs       int      `yaml:"interval_secs"`        // 探测间隔（秒）
	DestIPs            []string `yaml:"dest_ips"`             // 探测目的IP列表
	ProbeProtocol      string   `yaml:"probe_protocol"`       // 探测协议: tcp/udp/icmp
	RouteSwitchEnabled *bool    `yaml:"route_switch_enabled"` // 默认网关及路由切换开关（未配置默认启用）
	ProbePort          int      `yaml:"probe_port"`           // 探测端口（tcp/udp 使用）
	CNProbeISPs        []string `yaml:"cn_probe_isps"`        // 强制走大陆域名组的 ISP 名称
	IntlProbeISPs      []string `yaml:"intl_probe_isps"`      // 强制走海外域名组的 ISP 名称
	CNProbeDomains     []string `yaml:"cn_probe_domains"`     // 大陆域名组
	IntlProbeDomains   []string `yaml:"intl_probe_domains"`   // 海外域名组
	MinAlive           int      `yaml:"min_alive"`            // 判定存活的最低成功数
	TimeoutSecs        int      `yaml:"timeout_secs"`         // 单次探测超时（秒）
}

// SpecialTargetRoute 单组特殊目标路由配置
type SpecialTargetRoute struct {
	Name       string   `yaml:"name"`        // 组名称（用于缓存标识，缺省为 special_<序号>）
	Enabled    bool     `yaml:"enabled"`     // 该组是否启用
	Gateway    string   `yaml:"gateway"`     // 网关地址
	Targets    []string `yaml:"targets"`     // 静态目标 CIDR 列表
	TargetsURL string   `yaml:"targets_url"` // 远程目标列表 URL（支持 Linux/RouterOS 格式，与 targets 可共存合并）
}

// PolicyConfig 对应 config.yaml 中的 policy 节（策略规则优先级与直连网段绕行）
type PolicyConfig struct {
	ISPRulePriority int      `yaml:"isp_rule_priority"` // ISP from 规则起始优先级（第 N 个 ISP = 该值+N-1），默认 1000
	BypassConnected *bool    `yaml:"bypass_connected"`  // 直连网段走 main 表（未配置默认启用）
	BypassPriority  int      `yaml:"bypass_priority"`   // 直连绕行规则优先级，默认 500，须小于 ISP 规则优先级
	BypassExclude   []string `yaml:"bypass_exclude"`    // 不做直连绕行的网段（落在这些 CIDR 内的直连网段仍按 ISP 表走）
}

type Config struct {
	// 兼容旧版单组配置（已废弃，建议使用 special_target_routes）
	SpecialTargetsEnabled bool     `yaml:"special_targets_enabled"`
	Gateway               string   `yaml:"gateway"`
	Targets               []string `yaml:"targets"`
	// 新版多组特殊目标路由
	SpecialTargetRoutes []SpecialTargetRoute `yaml:"special_target_routes"`
	ISPs                []ISPConfig          `yaml:"isps"`
	Sync                SyncConfig           `yaml:"sync"`
	Detect              DetectConfig         `yaml:"detect"`
	Policy              PolicyConfig         `yaml:"policy"`
}

// ================= 全局变量 =================
var cidrRegex = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$`)

// taskMu: 串行化路由同步（runTask）与看门狗的规则修复，避免两者同时改同一张表/同一组规则
var taskMu sync.Mutex

const defaultRtTablesContent = `#
# reserved values
#
255     local
254     main
253     default
0       unspec
#
# local
#
#1      inr.ruhep
`

// ================= 主函数 =================
func main() {
	rand.Seed(time.Now().UnixNano())

	// 加载配置获取同步间隔
	conf := loadConfig()
	syncHours := conf.Sync.IntervalHours
	jitterSecs := conf.Sync.JitterSecs

	// 使用默认值兜底
	if syncHours <= 0 {
		syncHours = DEFAULT_SYNC_HOURS
	}
	if jitterSecs <= 0 {
		jitterSecs = DEFAULT_JITTER_SECS
	}

	fmt.Println("netrt 路由策略管理服务已启动 (支持私网与公网环境)...")
	fmt.Printf("配置路径：%s | 日志路径：%s\n", CONFIG, LOG_FILE)
	fmt.Printf("同步间隔：%d 小时 (+0~%d 秒随机抖动)\n", syncHours, jitterSecs)

	// 启动前预注册所有 ISP 路由表（含 rt_tables 自愈），
	// 避免探测/看门狗 goroutine 先于首次 runTask 运行时表名尚未注册导致操作失败
	for _, isp := range conf.ISPs {
		if strings.TrimSpace(isp.Table) == "" {
			continue
		}
		if err := ensureRtTable(isp.Table); err != nil {
			fmt.Printf("[警告] 启动预注册路由表 %s 失败：%v\n", isp.Table, err)
		}
	}

	// 启动独立的故障探测 goroutine（与路由同步并行运行）
	go runDetectLoop()

	// 启动路由看门狗 goroutine（定期检查 ISP 网关是否在路由表中）
	go runRouteWatchdog()

	for {
		runTask()
		nextRun := time.Duration(syncHours)*time.Hour + time.Duration(rand.Intn(jitterSecs))*time.Second
		fmt.Printf("[%s] 任务完成，下次同步：%v\n", time.Now().Format("15:04:05"), nextRun)
		time.Sleep(nextRun)
	}
}

// ================= 配置加载函数 =================
func loadConfig() Config {
	data, err := os.ReadFile(CONFIG)
	if err != nil {
		fmt.Printf("[警告] 读取配置失败：%v，使用默认配置\n", err)
		return Config{
			Sync: SyncConfig{
				IntervalHours: DEFAULT_SYNC_HOURS,
				JitterSecs:    DEFAULT_JITTER_SECS,
			},
		}
	}

	var conf Config
	if err := yaml.Unmarshal(data, &conf); err != nil {
		fmt.Printf("[警告] 解析 YAML 失败：%v，使用默认配置\n", err)
		return Config{
			Sync: SyncConfig{
				IntervalHours: DEFAULT_SYNC_HOURS,
				JitterSecs:    DEFAULT_JITTER_SECS,
			},
		}
	}

	return conf
}

// ================= 核心任务函数 =================
func runTask() {
	taskMu.Lock()
	defer taskMu.Unlock()

	logF, err := os.OpenFile(LOG_FILE, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		fmt.Printf("无法创建日志：%v\n", err)
		return
	}
	defer logF.Close()

	logger := func(format string, a ...interface{}) {
		msg := fmt.Sprintf(format, a...)
		fmt.Print(msg)
		logF.WriteString(time.Now().Format("2006-01-02 15:04:05 ") + msg)
	}

	logger("=== 路由同步任务开始 ===\n")

	// 重新加载最新配置
	conf := loadConfig()

	if len(conf.ISPs) == 0 && len(conf.Targets) == 0 && len(conf.SpecialTargetRoutes) == 0 {
		logger("[警告] 配置为空，跳过本次同步\n")
		return
	}

	// 0. 直连网段绕行规则：to <直连网段> lookup main，优先级排在 ISP from 规则之前，
	//    避免本机用 ISP 源地址访问直连网段（内网/VPN/Docker 网桥等）时被 ISP 表带到公网网关
	ensureConnectedBypassRules(conf, logger)

	// 1. 处理多组特殊目标路由（新版配置）
	if len(conf.SpecialTargetRoutes) > 0 {
		logger("[全局] 检测到 %d 组特殊目标路由配置\n", len(conf.SpecialTargetRoutes))
		for idx, str := range conf.SpecialTargetRoutes {
			groupName := strings.TrimSpace(str.Name)
			if groupName == "" {
				groupName = fmt.Sprintf("special_%d", idx+1)
			}

			if !str.Enabled {
				logger("[全局] 特殊路由组 %s 未启用，跳过\n", groupName)
				continue
			}
			if str.Gateway == "" || (len(str.Targets) == 0 && strings.TrimSpace(str.TargetsURL) == "") {
				logger("[全局] 特殊路由组 %s 配置不完整（gateway 或 targets/targets_url 均为空），跳过\n", groupName)
				continue
			}

			// 合并静态 targets 与远程 targets_url（远程失败时自动降级缓存）
			targets := make([]string, 0, len(str.Targets))
			targets = append(targets, str.Targets...)
			if strings.TrimSpace(str.TargetsURL) != "" {
				remoteTargets, err := fetchAndVerifyRoutes(str.TargetsURL, groupName)
				if err != nil {
					logger("[全局] 特殊路由组 %s 远程目标拉取失败：%v（仅使用静态 targets）\n", groupName, err)
				} else {
					targets = append(targets, remoteTargets...)
				}
			}

			// 去重：相同 CIDR 只保留第一次出现
			seen := make(map[string]bool, len(targets))
			uniq := targets[:0]
			for _, t := range targets {
				normalized := normalizeCIDR(t)
				if !seen[normalized] {
					seen[normalized] = true
					uniq = append(uniq, t)
				}
			}
			targets = uniq

			if len(targets) == 0 {
				logger("[全局] 特殊路由组 %s 无可用目标（静态与远程均为空），跳过\n", groupName)
				continue
			}

			// 检查网关是否可达
			matchedIP, matchedDev, isInRange := checkGatewayRange(str.Gateway)
			if isInRange {
				logger("[全局] 特殊路由组 %s 网关匹配成功 (本机 IP:%s, 设备:%s), 正在同步 %d 条特殊路由\n", groupName, matchedIP, matchedDev, len(targets))
				for _, target := range targets {
					applyRoute(target, str.Gateway, "", matchedDev)
				}
			} else {
				// 尝试通过路由表查找出口
				localIP, device, err := findInterfaceInfo(str.Gateway)
				if err == nil && localIP != "" && device != "" {
					logger("[全局] 特殊路由组 %s 通过路由表匹配成功 (本机 IP:%s, 设备:%s), 正在同步 %d 条特殊路由\n", groupName, localIP, device, len(targets))
					for _, target := range targets {
						applyRoute(target, str.Gateway, "", device)
					}
				} else {
					logger("[全局] 特殊路由组 %s 网关 %s 不在本机网卡地址范围内，跳过该组特殊路由\n", groupName, str.Gateway)
				}
			}
		}
	}

	// 2. 兼容旧版单组特殊目标路由配置（已废弃）
	if conf.SpecialTargetsEnabled && conf.Gateway != "" && len(conf.Targets) > 0 {
		logger("[警告] 检测到旧版 special_targets_enabled 配置，建议迁移到 special_target_routes\n")
		// 检查本机是否有网卡 IP 与 gateway 在同一网段（包含私有地址）
		matchedIP, matchedDev, isInRange := checkGatewayRange(conf.Gateway)
		if isInRange {
			logger("[全局] 旧版网关匹配成功 (本机 IP:%s, 设备:%s), 正在同步 %d 条特殊路由\n", matchedIP, matchedDev, len(conf.Targets))
			for _, target := range conf.Targets {
				applyRoute(target, conf.Gateway, "", matchedDev)
			}
		} else {
			// 尝试通过路由表查找出口（支持私有网关）
			localIP, device, err := findInterfaceInfo(conf.Gateway)
			if err == nil && localIP != "" && device != "" {
				logger("[全局] 旧版通过路由表匹配成功 (本机 IP:%s, 设备:%s), 正在同步 %d 条特殊路由\n", localIP, device, len(conf.Targets))
				for _, target := range conf.Targets {
					applyRoute(target, conf.Gateway, "", device)
				}
			} else {
				logger("[全局] 旧版网关 %s 不在本机网卡地址范围内，跳过特殊路由规则\n", conf.Gateway)
			}
		}
	} else if !conf.SpecialTargetsEnabled && len(conf.Targets) > 0 {
		logger("[全局] 旧版特殊目标路由开关未启用，跳过 %d 条目标\n", len(conf.Targets))
	}

	// 3. 处理各 ISP (包含私网和公网)
	// 获取系统当前默认网关，用于判断是否跳过 defaultrt
	systemDefaultGW := getDefaultGateway()

	// 主表快照：主表同步时先比对，已一致的前缀不再重复写入
	mainRoutes, err := listRoutes("main")
	if err != nil {
		logger("[警告] 读取主路由表失败：%v\n", err)
	}
	mainSnap := groupRoutesByDest(mainRoutes)
	// 用于跟踪已同步到主表的 CIDR，避免多 ISP 重复写入
	mainTableSynced := make(map[string]bool)

	// 网卡探测、src_ip 补全、同源冲突判定统一在 planISPs 中完成（看门狗复用同一套判定）
	for _, plan := range planISPs(conf, systemDefaultGW) {
		isp := plan.ISP
		logger("[ISP] 正在同步：%s\n", isp.Name)

		// A. 自动管理路由表 ID (注册到 /etc/iproute2/rt_tables)
		if err := ensureRtTable(isp.Table); err != nil {
			logger(" [失败] 注册表 %s: %v\n", isp.Table, err)
			continue
		}

		// B. 网卡探测结果 (自动识别私网/公网网卡)
		for _, note := range plan.Notes {
			logger("%s", note)
		}
		if plan.Action == planSkip {
			continue
		}

		// defaultrt 不应绑定任何 from src_ip 的策略 rule，先清理历史残留
		if isp.Table == "defaultrt" {
			cleanupSrcRulesExceptTable(isp.SrcIP, "", logger)
		}

		switch plan.Action {
		case planConflict:
			// 同源冲突时，清理该 src_ip 绑定到冲突表的历史残留，只保留已绑定表
			cleanupSrcRulesExceptTable(isp.SrcIP, plan.BoundTable, logger)
			logger(" [冲突] src_ip %s 已绑定表 %s，拒绝再次绑定到 %s（ISP:%s），已跳过\n", isp.SrcIP, plan.BoundTable, isp.Table, isp.Name)
			continue
		case planDefaultSkip:
			// 当 defaultrt 的网关与系统默认网关一致时，无需维护策略 rule，且应清理该 src_ip 的历史绑定
			logger("[ISP] %s 网关 %s 与系统默认网关一致，已清理 src_ip 的策略规则并跳过\n", isp.Name, isp.Gateway)
			continue
		}
		device := plan.Device

		// C. 备份当前路由表 (升级保护)
		backupPath := fmt.Sprintf("/tmp/rt_bak_%s.txt", isp.Table)
		exec.Command("sh", "-c", fmt.Sprintf("ip route show table %s > %s 2>/dev/null", isp.Table, backupPath)).Run()

		// D. 默认路由：先比对再改，不再 flush 整表（避免清空到重建之间该 src_ip 的流量落到 main 表、走错线路）
		if isp.Gateway == "" {
			logger(" [警告] %s 未配置 gateway，跳过路由表维护\n", isp.Name)
			continue
		}
		syncTableDefaultRoute(isp.Gateway, device, isp.SrcIP, isp.Table, logger)

		// E. 策略规则：先清理同 src_ip 绑定到其它表的历史规则，再按固定优先级维护当前表规则
		cleanupSrcRulesExceptTable(isp.SrcIP, isp.Table, logger)
		if isp.Table != "defaultrt" {
			ensureIpRuleClean(isp.SrcIP, isp.Table, plan.Priority, logger)
		}

		// F. 获取远程路由，与表内现有路由做差量同步（只增删变化的部分）
		var targets []string
		if isp.RemoteURL != "" {
			t, err := fetchAndVerifyRoutes(isp.RemoteURL, isp.Table)
			if err != nil {
				logger(" [拒绝] 远程数据校验失败：%v（表 %s 现有路由保持不变）\n", err, isp.Table)
				continue
			}
			targets = t
		}

		existing, err := listRoutes(isp.Table)
		if err != nil {
			logger(" [警告] 读取路由表 %s 失败：%v，跳过差量同步\n", isp.Table, err)
			continue
		}
		// 未配置 remote_url 时目标集为空：表内只保留默认路由（与原 flush 语义一致）
		changed, kept, removed := syncTableRoutes(isp.Table, isp.Gateway, device, targets, existing)
		if isp.RemoteURL == "" {
			if removed > 0 {
				logger(" [完成] %s 未配置 remote_url，已清理表 %s 中 %d 条非默认路由\n", isp.Name, isp.Table, removed)
			}
			continue
		}

		// 主路由表同步：仅在允许条件下写入，否则清理该 ISP 对应静态路由残留
		allowMainSync := isp.SyncToMain && isp.Gateway != systemDefaultGW
		mainChanged, mainRemoved := 0, 0
		for _, t := range targets {
			norm := normalizeCIDR(t)
			if allowMainSync {
				if !mainTableSynced[norm] {
					mainTableSynced[norm] = true
					if syncOneRoute(norm, isp.Gateway, device, "", mainSnap[norm]) {
						mainChanged++
					}
				}
			} else if !mainTableSynced[norm] && len(mainSnap[norm]) > 0 {
				removeRouteClean(norm, "")
				delete(mainSnap, norm)
				mainRemoved++
			}
		}

		logger(" [完成] %s 同步成功 (IP:%s, Dev:%s, 条目:%d, 新增/更新:%d, 未变:%d, 删除过期:%d, 主表同步:%v, 主表变更:%d, 主表清理:%d)\n",
			isp.Name, isp.SrcIP, device, len(targets), changed, kept, removed, isp.SyncToMain, mainChanged, mainRemoved)
	}

	logger("=== 路由同步任务结束 ===\n")
}

// ================= 辅助函数 =================

// checkGatewayRange: 检查本机是否有网卡 IP 与 gateway 在同一网段
// 返回：匹配的 IP、设备名、是否匹配（支持私有地址 10.x/172.16-31.x/192.168.x）
func checkGatewayRange(gatewayStr string) (string, string, bool) {
	gwIP := net.ParseIP(gatewayStr)
	if gwIP == nil {
		return "", "", false
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return "", "", false
	}

	for _, iface := range ifaces {
		// 跳过回环接口
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		// 跳过未启用的接口
		if iface.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil {
				continue
			}

			// 检查 gateway 是否在当前网段内（包含私有地址）
			if ipNet.Contains(gwIP) {
				return ipNet.IP.String(), iface.Name, true
			}
		}
	}

	return "", "", false
}

// findInterfaceInfo: 通过内核路由表自动锁定出口 IP 和设备（支持私有地址网关）
func findInterfaceInfo(gatewayStr string) (string, string, error) {
	out, err := exec.Command("ip", "route", "get", gatewayStr).CombinedOutput()
	if err != nil {
		if localIP, dev, ok := checkGatewayRange(gatewayStr); ok {
			return localIP, dev, nil
		}
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return "", "", err
		}
		return "", "", fmt.Errorf("%v: %s", err, msg)
	}
	fields := strings.Fields(string(out))
	var localIP, device string
	for i, f := range fields {
		if f == "dev" && i+1 < len(fields) {
			device = fields[i+1]
		}
		if f == "src" && i+1 < len(fields) {
			localIP = fields[i+1]
		}
	}
	if localIP == "" || device == "" {
		return "", "", fmt.Errorf("解析地址失败")
	}
	return localIP, device, nil
}

// findInterfaceBySrcIP: 通过显式 src_ip 反查网卡名（用于 route get 失败时兜底）
func findInterfaceBySrcIP(srcIP string) (string, error) {
	needle := strings.TrimSpace(srcIP)
	if needle == "" {
		return "", fmt.Errorf("src_ip 为空")
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil {
				continue
			}
			if ipNet.IP.String() == needle {
				return iface.Name, nil
			}
		}
	}

	return "", fmt.Errorf("未找到 src_ip %s 对应网卡", srcIP)
}

// ================= 策略优先级与 ISP 同步计划 =================

// policySettings: 解析并兜底后的 policy 配置
type policySettings struct {
	ISPBase        int
	BypassEnabled  bool
	BypassPriority int
}

func validRulePriority(p int) bool {
	return p >= 1 && p <= MAX_RULE_PRIORITY
}

// resolvePolicy: 读取 policy 节，未配置或越界时使用默认值
func resolvePolicy(conf Config) policySettings {
	ps := policySettings{
		ISPBase:        DEFAULT_ISP_RULE_PRIORITY,
		BypassEnabled:  true,
		BypassPriority: DEFAULT_BYPASS_PRIORITY,
	}
	if validRulePriority(conf.Policy.ISPRulePriority) {
		ps.ISPBase = conf.Policy.ISPRulePriority
	}
	if conf.Policy.BypassConnected != nil {
		ps.BypassEnabled = *conf.Policy.BypassConnected
	}
	if validRulePriority(conf.Policy.BypassPriority) {
		ps.BypassPriority = conf.Policy.BypassPriority
	}
	return ps
}

// ispRulePriority: ISP from 规则的固定优先级；isps[].priority 优先，否则为 起始优先级+序号
func ispRulePriority(ps policySettings, isp ISPConfig, idx int) int {
	if validRulePriority(isp.Priority) {
		return isp.Priority
	}
	p := ps.ISPBase + idx
	if p > MAX_RULE_PRIORITY {
		p = MAX_RULE_PRIORITY
	}
	return p
}

// ISP 同步计划动作
const (
	planApply       = iota // 正常维护路由表与策略规则
	planSkip               // 网卡/src_ip 探测失败，跳过
	planConflict           // src_ip 已被前面的 ISP 绑定到其它表，跳过
	planDefaultSkip        // defaultrt 网关与系统默认网关一致，跳过
)

// ispPlan: 单个 ISP 的同步计划（runTask 与看门狗共用同一套判定）
type ispPlan struct {
	ISP        ISPConfig // SrcIP 已补全
	Device     string
	Priority   int
	Action     int
	BoundTable string   // planConflict 时，src_ip 已绑定的表
	Notes      []string // 探测过程中的日志，由 runTask 输出
}

// planISPs: 探测各 ISP 出口网卡、补全 src_ip，并按"同一 src_ip 仅绑定 1 个表"硬约束给出动作（无副作用）
func planISPs(conf Config, systemDefaultGW string) []ispPlan {
	ps := resolvePolicy(conf)
	srcIPBinding := make(map[string]string)
	plans := make([]ispPlan, 0, len(conf.ISPs))

	for idx, isp := range conf.ISPs {
		p := ispPlan{ISP: isp, Priority: ispRulePriority(ps, isp, idx), Action: planSkip}

		localIP, device, err := findInterfaceInfo(isp.Gateway)
		if err != nil {
			if isp.SrcIP == "" {
				p.Notes = append(p.Notes, fmt.Sprintf(" [警告] 无法为网关 %s 探测接口：%v\n", isp.Gateway, err))
				plans = append(plans, p)
				continue
			}
			devBySrc, derr := findInterfaceBySrcIP(isp.SrcIP)
			if derr != nil {
				p.Notes = append(p.Notes, fmt.Sprintf(" [警告] 无法为网关 %s 探测接口：%v，且 src_ip 兜底失败：%v\n", isp.Gateway, err, derr))
				plans = append(plans, p)
				continue
			}
			localIP, device = isp.SrcIP, devBySrc
			p.Notes = append(p.Notes, fmt.Sprintf(" [提示] 网关探测失败，已通过 src_ip=%s 反查网卡 %s 继续\n", isp.SrcIP, device))
		}
		if p.ISP.SrcIP == "" {
			p.ISP.SrcIP = localIP
			p.Notes = append(p.Notes, fmt.Sprintf(" [提示] %s 未显式配置 src_ip，自动探测为 %s\n", isp.Name, localIP))
		}
		if p.ISP.SrcIP == "" {
			p.Notes = append(p.Notes, fmt.Sprintf(" [警告] %s 的 src_ip 为空，跳过该 ISP\n", isp.Name))
			plans = append(plans, p)
			continue
		}
		p.Device = device

		if bound, exists := srcIPBinding[p.ISP.SrcIP]; exists && bound != isp.Table {
			p.Action = planConflict
			p.BoundTable = bound
			plans = append(plans, p)
			continue
		}
		srcIPBinding[p.ISP.SrcIP] = isp.Table

		if isp.Table == "defaultrt" && isp.Gateway == systemDefaultGW {
			p.Action = planDefaultSkip
			plans = append(plans, p)
			continue
		}

		p.Action = planApply
		plans = append(plans, p)
	}
	return plans
}

// ================= ip rule 解析与维护 =================

// ipRule: `ip -4 rule show` 的一行
type ipRule struct {
	Pref  int
	From  string // 未出现时为 all
	To    string // 未出现时为 all
	Table string // lookup / table 的值（可能是表名或数字 ID）
	Extra bool   // 含 fwmark/iif/oif/not 等其它匹配条件或标志（本程序不管理这类规则）
	Raw   string
}

// listIPRules: 解析当前 IPv4 策略规则
func listIPRules() ([]ipRule, error) {
	out, err := exec.Command("ip", "-4", "rule", "show").Output()
	if err != nil {
		return nil, err
	}
	var rules []ipRule
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		pref, err := strconv.Atoi(strings.TrimSpace(line[:idx]))
		if err != nil {
			continue
		}
		r := ipRule{Pref: pref, From: "all", To: "all", Raw: line}
		f := strings.Fields(line[idx+1:])
		for i := 0; i < len(f); i++ {
			key := f[i]
			switch key {
			case "from", "to", "lookup", "table":
				if i+1 >= len(f) {
					r.Extra = true
					continue
				}
				val := f[i+1]
				i++
				switch key {
				case "from":
					r.From = val
				case "to":
					r.To = val
				default:
					r.Table = val
				}
			default:
				r.Extra = true
			}
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// sameRuleAddr: 比较规则中的地址（兼容 1.2.3.4 与 1.2.3.4/32 两种写法）
func sameRuleAddr(a, b string) bool {
	if a == b {
		return true
	}
	if a == "all" || b == "all" || a == "" || b == "" {
		return false
	}
	return normalizeCIDR(a) == normalizeCIDR(b)
}

// tableMatches: 比较表名与表 ID（精简系统下 `ip rule show` 可能输出数字 ID）
func tableMatches(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	if got == want {
		return true
	}
	gid, wid := resolveTableID(got), resolveTableID(want)
	return gid != "" && gid == wid
}

// isPlainSrcRule: 是否为 "from <srcIP> lookup <表>" 形式（无 to、无其它匹配条件）
func isPlainSrcRule(r ipRule, srcIP string) bool {
	return !r.Extra && r.To == "all" && r.Table != "" && sameRuleAddr(r.From, srcIP)
}

// ensureIpRuleClean: 按固定优先级幂等维护 from <srcIP> lookup <表>
// - 目标优先级上没有时先添加，添加成功后再删除旧优先级/重复的同类规则（先加后删，切换过程不断路）
// - 目标优先级上已有 1 条时保持不变
func ensureIpRuleClean(srcIP, tableName string, prio int, logger func(string, ...interface{})) {
	rules, err := listIPRules()
	if err != nil {
		logger(" [警告] 无法获取当前 rule 列表：%v\n", err)
		return
	}

	var exact []ipRule
	hasDesired := false
	for _, r := range rules {
		if !isPlainSrcRule(r, srcIP) || !tableMatches(r.Table, tableName) {
			continue
		}
		exact = append(exact, r)
		if r.Pref == prio {
			hasDesired = true
		}
	}

	if !hasDesired {
		out, err := exec.Command("ip", "-4", "rule", "add", "from", srcIP, "table", tableName, "priority", strconv.Itoa(prio)).CombinedOutput()
		if err != nil {
			// 添加失败时不动旧规则，保证至少还有一条可用
			logger(" [失败] 添加 rule %d: from %s lookup %s：%v %s\n", prio, srcIP, tableName, err, strings.TrimSpace(string(out)))
			return
		}
		logger(" [完成] 添加 rule %d: from %s lookup %s\n", prio, srcIP, tableName)
	}

	removed := 0
	keptOne := false
	for _, r := range exact {
		if r.Pref == prio && !keptOne {
			keptOne = true
			continue
		}
		if err := exec.Command("ip", "-4", "rule", "del", "priority", strconv.Itoa(r.Pref), "from", srcIP, "table", r.Table).Run(); err == nil {
			removed++
			logger(" [清理] 删除旧优先级/重复 rule: %s\n", r.Raw)
		}
	}

	if hasDesired && removed == 0 {
		logger(" [完成] rule 已存在且唯一: %d: from %s lookup %s\n", prio, srcIP, tableName)
	}
}

// cleanupSrcRulesExceptTable: 清理某 src_ip 绑定到非目标表的 "from <srcIP> lookup <表>" 规则
// keepTable 为空时，表示清理该 src_ip 的所有此类规则。带 to/fwmark/iif 等条件的规则不在清理范围内。
func cleanupSrcRulesExceptTable(srcIP, keepTable string, logger func(string, ...interface{})) {
	if strings.TrimSpace(srcIP) == "" {
		return
	}

	rules, err := listIPRules()
	if err != nil {
		logger(" [警告] 无法获取当前 rule 列表用于冲突清理：%v\n", err)
		return
	}

	deleted := 0
	for _, r := range rules {
		if !isPlainSrcRule(r, srcIP) {
			continue
		}
		if keepTable != "" && tableMatches(r.Table, keepTable) {
			continue
		}
		if err := exec.Command("ip", "-4", "rule", "del", "priority", strconv.Itoa(r.Pref), "from", srcIP, "table", r.Table).Run(); err == nil {
			deleted++
			logger(" [清理] 删除冲突 rule: %s\n", r.Raw)
		}
	}

	if deleted > 0 {
		if keepTable == "" {
			logger(" [完成] 已清理 src_ip %s 的全部策略 rule（%d 条）\n", srcIP, deleted)
		} else {
			logger(" [完成] 已清理 src_ip %s 非表 %s 的冲突 rule（%d 条）\n", srcIP, keepTable, deleted)
		}
	}
}

// ================= 直连网段绕行规则 =================

// connectedNetworks: main 表中内核生成的直连网段（proto kernel scope link），返回 CIDR -> 网卡
func connectedNetworks() (map[string]string, error) {
	out, err := exec.Command("ip", "-4", "route", "show", "table", "main", "proto", "kernel", "scope", "link").Output()
	if err != nil {
		return nil, err
	}
	nets := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		r, ok := parseRouteLine(line)
		if !ok || r.Dest == "default" || !isUnicastRoute(r) {
			continue
		}
		nets[r.Dest] = r.Dev
	}
	return nets, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ensureConnectedBypassRules: 维护 "to <直连网段> lookup main"（优先级 policy.bypass_priority）
// - 本程序只管理该优先级上的 from all to <网段> lookup main 规则，网段消失时自动删除
// - 已有更靠前的同类规则（如 docker-eth1-return.sh 在 90 加的）时不重复添加
// - bypass_connected=false 或未配置 ISP 时，清理本程序加过的绕行规则
// 只在有变化时输出日志
func ensureConnectedBypassRules(conf Config, logger func(string, ...interface{})) {
	ps := resolvePolicy(conf)
	rules, err := listIPRules()
	if err != nil {
		logger(" [警告] 无法获取当前 rule 列表用于直连绕行：%v\n", err)
		return
	}

	owned := make(map[string][]ipRule) // 本程序优先级上的绕行规则
	covered := make(map[string]bool)   // 已有更靠前的同类规则
	for _, r := range rules {
		if r.Extra || r.From != "all" || r.To == "all" || !tableMatches(r.Table, "main") {
			continue
		}
		to := normalizeCIDR(r.To)
		if r.Pref == ps.BypassPriority {
			owned[to] = append(owned[to], r)
		} else if r.Pref < ps.BypassPriority {
			covered[to] = true
		}
	}

	want := make(map[string]string)
	enabled := ps.BypassEnabled && len(conf.ISPs) > 0
	if enabled {
		nets, err := connectedNetworks()
		if err != nil {
			// 读不到直连网段时不做任何删除，避免误删
			logger(" [警告] 读取直连网段失败：%v，跳过直连绕行维护\n", err)
			return
		}
		want = nets

		// bypass_exclude：落在排除网段内的直连网段不做绕行
		for _, ex := range conf.Policy.BypassExclude {
			ex = strings.TrimSpace(ex)
			if ex == "" {
				continue
			}
			_, exNet, err := net.ParseCIDR(normalizeCIDR(ex))
			if err != nil {
				logger(" [警告] policy.bypass_exclude 中的 %q 不是合法 CIDR，已忽略\n", ex)
				continue
			}
			exOnes, _ := exNet.Mask.Size()
			for n := range want {
				_, nNet, err := net.ParseCIDR(n)
				if err != nil {
					continue
				}
				if nOnes, _ := nNet.Mask.Size(); nOnes >= exOnes && exNet.Contains(nNet.IP) {
					delete(want, n)
				}
			}
		}

		minISP := 0
		for idx, isp := range conf.ISPs {
			p := ispRulePriority(ps, isp, idx)
			if minISP == 0 || p < minISP {
				minISP = p
			}
		}
		if ps.BypassPriority >= minISP {
			logger(" [警告] policy.bypass_priority(%d) 不小于 ISP 规则最小优先级(%d)，直连绕行不会生效\n", ps.BypassPriority, minISP)
		}
	}

	prioStr := strconv.Itoa(ps.BypassPriority)
	for _, n := range sortedKeys(want) {
		if len(owned[n]) > 0 || covered[n] {
			continue
		}
		out, err := exec.Command("ip", "-4", "rule", "add", "to", n, "table", "main", "priority", prioStr).CombinedOutput()
		if err != nil {
			logger(" [失败] 添加直连绕行 rule %d: to %s lookup main：%v %s\n", ps.BypassPriority, n, err, strings.TrimSpace(string(out)))
			continue
		}
		logger(" [绕行] 添加 rule %d: to %s lookup main（直连网段，网卡 %s）\n", ps.BypassPriority, n, want[n])
	}

	for _, n := range sortedKeys(owned) {
		keep := 0
		if _, ok := want[n]; ok {
			keep = 1
		}
		rs := owned[n]
		for i := keep; i < len(rs); i++ {
			if err := exec.Command("ip", "-4", "rule", "del", "priority", prioStr, "to", n, "table", "main").Run(); err == nil {
				logger(" [绕行] 删除 rule: %s\n", rs[i].Raw)
			}
		}
	}
}

// ================= 路由解析与差量同步 =================

// routeEntry: `ip -4 route show` 的一行
type routeEntry struct {
	Type   string // 路由类型（unreachable/blackhole 等），空表示 unicast
	Dest   string // 规范化后的 CIDR，或 "default"
	Via    string
	Dev    string
	Src    string
	Metric string
	Raw    string
}

var routeTypeKeywords = map[string]bool{
	"unicast": true, "unreachable": true, "blackhole": true, "prohibit": true, "throw": true,
	"local": true, "broadcast": true, "multicast": true, "anycast": true, "nat": true,
}

func parseRouteLine(line string) (routeEntry, bool) {
	f := strings.Fields(line)
	if len(f) == 0 || f[0] == "nexthop" {
		return routeEntry{}, false
	}
	r := routeEntry{Raw: strings.TrimSpace(line)}
	i := 0
	if routeTypeKeywords[f[0]] {
		r.Type = f[0]
		i = 1
	}
	if i >= len(f) {
		return routeEntry{}, false
	}
	if f[i] == "default" {
		r.Dest = "default"
	} else {
		r.Dest = normalizeCIDR(f[i])
		if _, _, err := net.ParseCIDR(r.Dest); err != nil {
			return routeEntry{}, false
		}
	}
	for j := i + 1; j+1 < len(f); j++ {
		switch f[j] {
		case "via":
			r.Via = f[j+1]
			j++
		case "dev":
			r.Dev = f[j+1]
			j++
		case "src":
			r.Src = f[j+1]
			j++
		case "metric":
			r.Metric = f[j+1]
			j++
		}
	}
	return r, true
}

// listRoutes: 读取指定路由表的 IPv4 路由
func listRoutes(table string) ([]routeEntry, error) {
	out, err := exec.Command("ip", "-4", "route", "show", "table", table).Output()
	if err != nil {
		return nil, err
	}
	var routes []routeEntry
	for _, line := range strings.Split(string(out), "\n") {
		if r, ok := parseRouteLine(line); ok {
			routes = append(routes, r)
		}
	}
	return routes, nil
}

func groupRoutesByDest(routes []routeEntry) map[string][]routeEntry {
	m := make(map[string][]routeEntry)
	for _, r := range routes {
		m[r.Dest] = append(m[r.Dest], r)
	}
	return m
}

func isZeroMetric(m string) bool { return m == "" || m == "0" }

func isUnicastRoute(r routeEntry) bool { return r.Type == "" || r.Type == "unicast" }

// routeMatches: 是否为期望的 "<dest> via <via> dev <dev>"（metric 0 的单播路由）
func routeMatches(r routeEntry, via, dev string) bool {
	return isUnicastRoute(r) && isZeroMetric(r.Metric) && r.Via == via && (dev == "" || r.Dev == dev)
}

// delRoute: 按解析出的关键字段精确删除一条路由
func delRoute(r routeEntry, table string) error {
	args := []string{"-4", "route", "del"}
	if !isUnicastRoute(r) {
		args = append(args, r.Type)
	}
	args = append(args, r.Dest)
	if r.Via != "" {
		args = append(args, "via", r.Via)
	}
	if r.Dev != "" {
		args = append(args, "dev", r.Dev)
	}
	if r.Metric != "" {
		args = append(args, "metric", r.Metric)
	}
	if table != "" {
		args = append(args, "table", table)
	}
	return exec.Command("ip", args...).Run()
}

// syncOneRoute: 让 dest 在表中只保留一条 "via <via> dev <dev>"；已一致时不做任何操作
// 先 replace 写入新路由，再删除其它 metric 的旧条目（先加后删，不留空窗）。返回是否有变更。
func syncOneRoute(dest, via, dev, table string, existing []routeEntry) bool {
	matched := false
	for _, r := range existing {
		if routeMatches(r, via, dev) {
			matched = true
			break
		}
	}
	if matched && len(existing) == 1 {
		return false
	}

	changed := false
	if !matched {
		args := []string{"-4", "route", "replace", dest, "via", via}
		if dev != "" {
			args = append(args, "dev", dev)
		}
		if table != "" {
			args = append(args, "table", table)
		}
		if err := exec.Command("ip", args...).Run(); err != nil {
			// 新路由没写进去时不删旧条目
			return false
		}
		changed = true
	}
	// replace 只覆盖 metric 0 的条目，其它 metric 的旧条目单独删除
	for _, r := range existing {
		if isZeroMetric(r.Metric) {
			continue
		}
		if delRoute(r, table) == nil {
			changed = true
		}
	}
	return changed
}

// syncTableRoutes: ISP 专用表差量同步（默认路由由 syncTableDefaultRoute 单独维护，这里不动）
// 目标集内的前缀确保存在且一致，表内多出的非默认路由删除。返回 新增/更新、未变、删除 条数。
func syncTableRoutes(table, via, dev string, targets []string, existing []routeEntry) (int, int, int) {
	byDest := make(map[string][]routeEntry)
	for _, r := range existing {
		if r.Dest == "default" {
			continue
		}
		byDest[r.Dest] = append(byDest[r.Dest], r)
	}

	changed, kept, removed := 0, 0, 0
	want := make(map[string]bool, len(targets))
	for _, t := range targets {
		n := normalizeCIDR(t)
		if want[n] {
			continue
		}
		want[n] = true
		if syncOneRoute(n, via, dev, table, byDest[n]) {
			changed++
		} else {
			kept++
		}
	}

	for dest, rs := range byDest {
		if want[dest] {
			continue
		}
		for _, r := range rs {
			if delRoute(r, table) == nil {
				removed++
			}
		}
	}
	return changed, kept, removed
}

// syncTableDefaultRoute: 比对表内默认路由，不一致时 replace，并删除其它 metric 的多余默认路由
func syncTableDefaultRoute(gw, dev, src, table string, logger func(string, ...interface{})) {
	existing, err := listRoutes(table)
	if err != nil {
		existing = nil
	}
	var defs []routeEntry
	for _, r := range existing {
		if r.Dest == "default" {
			defs = append(defs, r)
		}
	}

	ok := false
	for _, r := range defs {
		if routeMatches(r, gw, dev) && r.Src == src {
			ok = true
			break
		}
	}
	if !ok {
		out, err := exec.Command("ip", "-4", "route", "replace", "default", "via", gw, "dev", dev, "src", src, "table", table).CombinedOutput()
		if err != nil {
			logger(" [失败] 更新表 %s 默认路由 via %s dev %s src %s：%v %s\n", table, gw, dev, src, err, strings.TrimSpace(string(out)))
			return
		}
		logger(" [操作] 已更新表 %s 默认路由: via %s dev %s src %s\n", table, gw, dev, src)
	}

	for _, r := range defs {
		if isZeroMetric(r.Metric) {
			continue
		}
		if delRoute(r, table) == nil {
			logger(" [清理] 删除表 %s 多余默认路由: %s\n", table, r.Raw)
		}
	}
}

// isPrivateIP reports whether the given CIDR or IP string belongs to an RFC1918 private address range.
func isPrivateIP(cidr string) bool {
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
	}
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		ip = net.ParseIP(cidr)
	}
	if ip == nil {
		return false
	}
	for _, r := range privateRanges {
		_, network, _ := net.ParseCIDR(r)
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// ================= 故障探测与默认路由切换 =================

// probeDestTCP: 用 TCP 拨测探测目的IP是否可达（从指定 src_ip 出口）
func probeDestTCP(srcIP, destIP string, port, timeoutSecs int) bool {
	if port <= 0 {
		return false
	}
	timeout := time.Duration(timeoutSecs) * time.Second
	addr := fmt.Sprintf("%s:%d", destIP, port)

	// 绑定源IP出口
	localAddr, err := net.ResolveTCPAddr("tcp", srcIP+":0")
	if err != nil {
		return false
	}
	dialer := net.Dialer{
		LocalAddr: localAddr,
		Timeout:   timeout,
	}
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// buildDNSQuery: 构造最小 DNS 查询报文（A 记录）
func buildDNSQuery(domain string, txid uint16) []byte {
	msg := make([]byte, 0, 64)
	// Header
	msg = append(msg,
		byte(txid>>8), byte(txid), // ID
		0x01, 0x00, // Flags: standard query, RD=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
	)

	parts := strings.Split(strings.Trim(domain, "."), ".")
	for _, p := range parts {
		if p == "" || len(p) > 63 {
			continue
		}
		msg = append(msg, byte(len(p)))
		msg = append(msg, []byte(p)...)
	}
	msg = append(msg, 0x00)       // end of QNAME
	msg = append(msg, 0x00, 0x01) // QTYPE=A
	msg = append(msg, 0x00, 0x01) // QCLASS=IN

	return msg
}

// probeDestUDP: 用 UDP 探测目的IP端口可达性；53 端口使用 DNS 查询提高有效性
func probeDestUDP(srcIP, destIP string, port, timeoutSecs int) bool {
	if port <= 0 {
		return false
	}
	timeout := time.Duration(timeoutSecs) * time.Second
	if timeout <= 0 {
		timeout = time.Duration(DEFAULT_PROBE_TIMEOUT) * time.Second
	}

	var localAddr *net.UDPAddr
	if srcIP != "" {
		ip := net.ParseIP(srcIP)
		if ip == nil {
			return false
		}
		localAddr = &net.UDPAddr{IP: ip, Port: 0}
	}

	dialer := net.Dialer{LocalAddr: localAddr, Timeout: timeout}
	conn, err := dialer.Dial("udp4", fmt.Sprintf("%s:%d", destIP, port))
	if err != nil {
		return false
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	var payload []byte
	var txid uint16
	if port == 53 {
		txid = uint16(rand.Intn(65536))
		payload = buildDNSQuery("www.example.com", txid)
	} else {
		payload = []byte("netrt-udp-probe")
	}

	if _, err := conn.Write(payload); err != nil {
		return false
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n <= 0 {
		return false
	}

	// 对 DNS 响应做最小校验：返回包长度足够且事务 ID 匹配
	if port == 53 {
		if n < 12 {
			return false
		}
		respID := uint16(buf[0])<<8 | uint16(buf[1])
		return respID == txid
	}

	return true
}

// probeDestICMP: 用系统 ping 执行 ICMP 探测（从指定 src_ip 出口）
func probeDestICMP(srcIP, destIP string, timeoutSecs int) bool {
	if timeoutSecs <= 0 {
		timeoutSecs = DEFAULT_PROBE_TIMEOUT
	}

	args := []string{"-c", "1", "-W", strconv.Itoa(timeoutSecs)}
	if srcIP != "" {
		args = append(args, "-I", srcIP)
	}
	args = append(args, destIP)

	return exec.Command("ping", args...).Run() == nil
}

// probeDestIP: 按协议执行探测
func probeDestIP(srcIP, destIP, protocol string, port, timeoutSecs int) bool {
	switch strings.ToLower(protocol) {
	case "icmp":
		return probeDestICMP(srcIP, destIP, timeoutSecs)
	case "udp":
		return probeDestUDP(srcIP, destIP, port, timeoutSecs)
	default:
		return probeDestTCP(srcIP, destIP, port, timeoutSecs)
	}
}

// probeISP: 从 isp.SrcIP 出口探测 destIPs，返回成功探测数
func probeISP(isp ISPConfig, destIPs []string, protocol string, port, timeoutSecs int) int {
	alive := 0
	for _, dest := range destIPs {
		if probeDestIP(isp.SrcIP, dest, protocol, port, timeoutSecs) {
			alive++
		}
	}
	return alive
}

// buildISPGroupMap: 根据 ISP 名称构造分组映射，支持大小写无关匹配
func buildISPGroupMap(cnISPs, intlISPs []string) map[string]string {
	out := make(map[string]string)
	for _, n := range cnISPs {
		k := strings.ToLower(strings.TrimSpace(n))
		if k != "" {
			out[k] = "cn"
		}
	}
	for _, n := range intlISPs {
		k := strings.ToLower(strings.TrimSpace(n))
		if k != "" {
			out[k] = "intl"
		}
	}
	return out
}

// resolveDomainsToIPv4: 将域名列表解析为去重后的 IPv4 列表
func resolveDomainsToIPv4(domains []string, timeoutSecs int) []string {
	if timeoutSecs <= 0 {
		timeoutSecs = DEFAULT_PROBE_TIMEOUT
	}
	resolver := net.Resolver{}
	seen := make(map[string]bool)
	var out []string

	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSecs)*time.Second)
		addrs, err := resolver.LookupIPAddr(ctx, d)
		cancel()
		if err != nil {
			continue
		}

		for _, a := range addrs {
			v4 := a.IP.To4()
			if v4 == nil {
				continue
			}
			s := v4.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}

	return out
}

// replaceDefaultGateway: 替换主路由表默认路由
// oldGW 为空时只执行 add，不执行 del
func replaceDefaultGateway(oldGW, newGW string, logger func(string, ...interface{})) {
	logger("[探测] 替换默认路由: %s → %s\n", oldGW, newGW)
	if oldGW != "" {
		exec.Command("ip", "route", "del", "default", "via", oldGW).Run()
	}
	exec.Command("ip", "route", "add", "default", "via", newGW).Run()
}

// deleteISPRoutes: 删除某 ISP 出口的所有非默认路由
func deleteISPRoutes(isp ISPConfig, logger func(string, ...interface{})) {
	logger("[探测] 出口 %s (%s) 全不通，删除其路由表 %s 中的非默认路由\n", isp.Name, isp.SrcIP, isp.Table)
	// 获取该路由表中所有非 default 路由并逐条删除
	out, err := exec.Command("ip", "route", "show", "table", isp.Table).Output()
	if err != nil {
		logger("[探测] 无法获取路由表 %s: %v\n", isp.Table, err)
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "default") {
			continue // 跳过空行和默认路由
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		dest := fields[0]
		exec.Command("ip", "route", "del", dest, "table", isp.Table).Run()
		logger("[探测]   已删除路由: %s table %s\n", dest, isp.Table)
	}
}

// getDefaultGateway: 从主路由表读取当前默认网关
func getDefaultGateway() string {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	// 输出格式: "default via 1.2.3.4 dev eth0 ..."
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}

// runDetectLoop: 独立 goroutine，定期探测各 ISP 出口，故障时自动切换默认路由
// 由 config.yaml 的 isps[].gateway/src_ip 驱动
func runDetectLoop() {
	for {
		conf := loadConfig()
		dc := conf.Detect

		// 探测逻辑总开关：未配置或非 false 均视为启用；显式配置 enabled: false 时关闭探测
		detectEnabled := true
		if dc.Enabled != nil {
			detectEnabled = *dc.Enabled
		}
		if !detectEnabled {
			sleepSecs := dc.IntervalSecs
			if sleepSecs <= 0 {
				sleepSecs = DEFAULT_DETECT_INTERVAL
			}
			fmt.Println("[探测] 探测逻辑开关已关闭（detect.enabled=false），本轮跳过")
			time.Sleep(time.Duration(sleepSecs) * time.Second)
			continue
		}

		// 填充默认值
		if dc.IntervalSecs <= 0 {
			dc.IntervalSecs = DEFAULT_DETECT_INTERVAL
		}
		probeProtocol := strings.ToLower(strings.TrimSpace(dc.ProbeProtocol))
		if probeProtocol == "" {
			probeProtocol = "tcp"
		}
		switch probeProtocol {
		case "icmp":
			dc.ProbePort = 0
		case "udp", "tcp":
			if dc.ProbePort <= 0 {
				dc.ProbePort = DEFAULT_PROBE_PORT
			}
		default:
			probeProtocol = "tcp"
			if dc.ProbePort <= 0 {
				dc.ProbePort = DEFAULT_PROBE_PORT
			}
		}
		if dc.MinAlive <= 0 {
			dc.MinAlive = DEFAULT_MIN_ALIVE
		}
		if dc.TimeoutSecs <= 0 {
			dc.TimeoutSecs = DEFAULT_PROBE_TIMEOUT
		}
		routeSwitchEnabled := true
		if dc.RouteSwitchEnabled != nil {
			routeSwitchEnabled = *dc.RouteSwitchEnabled
		}
		hasDomainGroups := probeProtocol == "tcp" &&
			(len(dc.CNProbeDomains) > 0 || len(dc.IntlProbeDomains) > 0) &&
			(len(dc.CNProbeISPs) > 0 || len(dc.IntlProbeISPs) > 0)
		if len(dc.DestIPs) == 0 && !hasDomainGroups {
			// 无探测目标，跳过本轮
			time.Sleep(time.Duration(dc.IntervalSecs) * time.Second)
			continue
		}

		// 打开日志（追加模式，与 runTask 共用文件）
		logF, err := os.OpenFile(LOG_FILE, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		logger := func(format string, a ...interface{}) {
			msg := fmt.Sprintf(format, a...)
			fmt.Print(msg)
			if err == nil {
				logF.WriteString(time.Now().Format("2006-01-02 15:04:05 ") + msg)
			}
		}
		if err == nil {
			defer logF.Close()
		}

		probeMode := "ICMP"
		if probeProtocol != "icmp" {
			probeMode = fmt.Sprintf("%s:%d", strings.ToUpper(probeProtocol), dc.ProbePort)
		}
		logger("=== 故障探测开始 (mode:%s switch:%v dest:%v) ===\n", probeMode, routeSwitchEnabled, dc.DestIPs)

		ispGroupMap := buildISPGroupMap(dc.CNProbeISPs, dc.IntlProbeISPs)
		cnTargets := resolveDomainsToIPv4(dc.CNProbeDomains, dc.TimeoutSecs)
		intlTargets := resolveDomainsToIPv4(dc.IntlProbeDomains, dc.TimeoutSecs)
		if probeProtocol == "tcp" && len(ispGroupMap) > 0 {
			logger("[探测] TCP域名分组已启用 (cn_isps:%d, intl_isps:%d, cn_domains:%d -> %dIP, intl_domains:%d -> %dIP)\n",
				len(dc.CNProbeISPs), len(dc.IntlProbeISPs), len(dc.CNProbeDomains), len(cnTargets), len(dc.IntlProbeDomains), len(intlTargets))
		}

		// 获取当前默认网关
		currentDefaultGW := getDefaultGateway()
		logger("[探测] 当前默认网关: %s\n", currentDefaultGW)

		// 找出哪个 ISP 是当前默认出口（gateway 匹配当前默认网关）
		var defaultISP *ISPConfig
		for i := range conf.ISPs {
			if conf.ISPs[i].Gateway == currentDefaultGW {
				defaultISP = &conf.ISPs[i]
				break
			}
		}

		var defaultISPDown bool
		var fallbackGW string // 可用备用网关

		for _, isp := range conf.ISPs {
			// src_ip 留空时，通过网关自动探测本机出口 IP
			if isp.SrcIP == "" {
				localIP, _, err := findInterfaceInfo(isp.Gateway)
				if err != nil || localIP == "" {
					logger("[探测] %s (gw:%s) 无法探测出口IP，跳过\n", isp.Name, isp.Gateway)
					continue
				}
				isp.SrcIP = localIP
			} else {
				if _, err := findInterfaceBySrcIP(isp.SrcIP); err != nil {
					logger("[探测] %s (src:%s gw:%s) src_ip 无法匹配本机网卡，跳过\n", isp.Name, isp.SrcIP, isp.Gateway)
					continue
				}
			}
			probeTargets := dc.DestIPs
			if probeProtocol == "tcp" && len(ispGroupMap) > 0 {
				group := ispGroupMap[strings.ToLower(strings.TrimSpace(isp.Name))]
				switch group {
				case "cn":
					if len(cnTargets) > 0 {
						probeTargets = cnTargets
					}
				case "intl":
					if len(intlTargets) > 0 {
						probeTargets = intlTargets
					}
				}
			}

			if len(probeTargets) == 0 {
				logger("[探测] %s (src:%s gw:%s) 无可用探测目标，跳过\n", isp.Name, isp.SrcIP, isp.Gateway)
				continue
			}

			aliveCount := probeISP(isp, probeTargets, probeProtocol, dc.ProbePort, dc.TimeoutSecs)
			logger("[探测] %s (src:%s gw:%s) 存活探测: %d/%d\n",
				isp.Name, isp.SrcIP, isp.Gateway, aliveCount, len(probeTargets))

			isDefault := defaultISP != nil && isp.Name == defaultISP.Name

			if aliveCount < dc.MinAlive {
				if isDefault {
					// 默认出口不通
					defaultISPDown = true
					logger("[探测] 默认出口 %s 不通\n", isp.Name)
				} else {
					if routeSwitchEnabled {
						// 非默认出口全不通 → 删除其非默认路由
						deleteISPRoutes(isp, logger)
					} else {
						logger("[探测] 路由切换开关已关闭，跳过删除出口 %s 的路由\n", isp.Name)
					}
				}
			} else if !isDefault {
				// 非默认出口可用，记录为备用
				if fallbackGW == "" {
					fallbackGW = isp.Gateway
					logger("[探测] 备用出口可用: %s (gw:%s)\n", isp.Name, fallbackGW)
				}
			}
		}

		// 当默认出口不通且有可用备用出口时，替换默认路由
		if routeSwitchEnabled && defaultISPDown && fallbackGW != "" {
			replaceDefaultGateway(currentDefaultGW, fallbackGW, logger)
		} else if !routeSwitchEnabled && defaultISPDown {
			logger("[探测] 路由切换开关已关闭，默认出口故障时不执行切换\n")
		}

		logger("=== 故障探测结束 ===\n")
		time.Sleep(time.Duration(dc.IntervalSecs) * time.Second)
	}
}

// ================= 路由看门狗 =================

// runRouteWatchdog: 定期检查各 ISP 专用表默认路由与固定优先级策略规则是否在位，缺失时触发重新同步；
// 同时维护直连绕行规则（网卡/Docker 网桥增减后 5 分钟内跟上）
func runRouteWatchdog() {
	wlog := func(format string, a ...interface{}) {
		fmt.Printf("[%s] [看门狗]%s", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
	}

	for {
		time.Sleep(WATCHDOG_INTERVAL)

		conf := loadConfig()
		if len(conf.ISPs) == 0 {
			continue
		}

		taskMu.Lock()
		ensureConnectedBypassRules(conf, wlog)
		reason := checkISPState(conf)
		taskMu.Unlock()

		if reason != "" {
			wlog(" %s，触发重新同步\n", reason)
			runTask() // 一次 runTask 会同步所有 ISP
		}
	}
}

// checkISPState: 精确检查每个应被维护的 ISP（与 runTask 同一套判定）：
// 专用表中有 "default via <gw> dev <dev> src <src>"，非 defaultrt 表还要有固定优先级的 from 规则。
// 返回第一个缺失项的描述，全部正常返回空串。
func checkISPState(conf Config) string {
	rules, err := listIPRules()
	if err != nil {
		return ""
	}

	for _, p := range planISPs(conf, getDefaultGateway()) {
		isp := p.ISP
		if p.Action != planApply || isp.Gateway == "" || p.Device == "" {
			continue
		}
		// src_ip 不在本机网卡上时 runTask 也写不进去，跳过以免每 5 分钟空转触发
		if _, err := findInterfaceBySrcIP(isp.SrcIP); err != nil {
			continue
		}

		routes, err := listRoutes(isp.Table)
		if err != nil {
			return fmt.Sprintf("%s 读取路由表 %s 失败（%v）", isp.Name, isp.Table, err)
		}
		hasDefault := false
		for _, r := range routes {
			if r.Dest == "default" && routeMatches(r, isp.Gateway, p.Device) && r.Src == isp.SrcIP {
				hasDefault = true
				break
			}
		}
		if !hasDefault {
			return fmt.Sprintf("%s 表 %s 缺少默认路由 via %s dev %s src %s", isp.Name, isp.Table, isp.Gateway, p.Device, isp.SrcIP)
		}

		if isp.Table == "defaultrt" {
			continue
		}
		hasRule := false
		for _, r := range rules {
			if r.Pref == p.Priority && isPlainSrcRule(r, isp.SrcIP) && tableMatches(r.Table, isp.Table) {
				hasRule = true
				break
			}
		}
		if !hasRule {
			return fmt.Sprintf("%s 缺少策略规则 %d: from %s lookup %s", isp.Name, p.Priority, isp.SrcIP, isp.Table)
		}
	}
	return ""
}

// applyRoute: 应用单条路由（支持主路由表和专用路由表）
func applyRoute(target, via, table, dev string) {
	if !strings.Contains(target, "/") {
		target += "/32"
	}

	// 构建命令参数
	args := []string{"route", "replace", target, "via", via}
	if dev != "" {
		args = append(args, "dev", dev)
	}
	if table != "" {
		args = append(args, "table", table)
	}

	exec.Command("ip", args...).Run()
}

// removeRouteClean: 删除目标前缀在指定路由表中的所有路由项（含不同 metric）
func removeRouteClean(target, table string) {
	if !strings.Contains(target, "/") {
		target += "/32"
	}

	for i := 0; i < 10; i++ {
		delArgs := []string{"route", "del", target}
		if table != "" {
			delArgs = append(delArgs, "table", table)
		}
		if err := exec.Command("ip", delArgs...).Run(); err != nil {
			break
		}
	}
}

// downloadWithRetry: 带重试的 HTTP 下载
func downloadWithRetry(url string) ([]byte, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	var lastErr error
	for i := 1; i <= MAX_RETRIES; i++ {
		resp, err := client.Get(url)
		if err == nil {
			if resp.StatusCode == http.StatusOK {
				defer resp.Body.Close()
				return io.ReadAll(resp.Body)
			}
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			resp.Body.Close()
		} else {
			lastErr = err
		}
		if i < MAX_RETRIES {
			time.Sleep(RETRY_INTERVAL)
		}
	}
	return nil, lastErr
}

// getCachePath: 获取 ISP 路由的本地缓存文件路径
func getCachePath(tableName string) string {
	return fmt.Sprintf("%s/%s.routes", ROUTE_CACHE_DIR, tableName)
}

// fetchAndVerifyRoutes: 从远程获取内容并验证合法性（带重试和本地缓存降级）
// 支持格式 1: route add -net 223.252.221.0/24 gw DESTGW（网段）
// 支持格式 2: route add -host 1.2.3.4 gw DESTGW（单主机，自动补 /32）
// 支持格式 3: add address=223.252.214.0/23 comment="" list=List_ChinaTelecom
func fetchAndVerifyRoutes(url string, tableName string) ([]string, error) {
	// 确保缓存目录存在
	os.MkdirAll(ROUTE_CACHE_DIR, 0755)

	var content []byte
	var fromCache bool

	// 带重试下载
	data, err := downloadWithRetry(url)
	if err != nil {
		// 下载失败，尝试使用本地缓存
		cachePath := getCachePath(tableName)
		cachedData, cacheErr := os.ReadFile(cachePath)
		if cacheErr != nil {
			return nil, fmt.Errorf("网络请求失败：%v（且无本地缓存可用）", err)
		}
		content = cachedData
		fromCache = true
		fmt.Printf(" [降级] 远程下载失败，使用本地缓存: %s\n", cachePath)
	} else {
		content = data
	}

	// 解析路由条目
	targets := parseRouteContent(string(content))

	if len(targets) == 0 {
		return nil, fmt.Errorf("解析完成，但未发现任何合法的路由条目")
	}

	// 去重：相同 CIDR 只保留第一次出现
	seen := make(map[string]bool, len(targets))
	uniq := targets[:0]
	for _, t := range targets {
		normalized := normalizeCIDR(t)
		if !seen[normalized] {
			seen[normalized] = true
			uniq = append(uniq, t)
		}
	}

	// 下载成功时更新本地缓存
	if !fromCache {
		cachePath := getCachePath(tableName)
		os.WriteFile(cachePath, content, 0644)
	}

	return uniq, nil
}

// parseRouteContent: 从文本内容中解析路由条目
func parseRouteContent(text string) []string {
	var targets []string
	scanner := bufio.NewScanner(strings.NewReader(text))

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// 跳过空行和注释
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		var candidate string

		if strings.Contains(line, "route add -net") || strings.Contains(line, "route add -host") {
			// 逻辑 A: Linux 格式（-net 网段路由 / -host 单主机路由，裸 IP 下游自动补 /32）
			fields := strings.Fields(line)
			for i, f := range fields {
				if (f == "-net" || f == "-host") && i+1 < len(fields) {
					candidate = fields[i+1]
					break
				}
			}
		} else if strings.Contains(line, "address=") {
			// 逻辑 B: MikroTik 格式
			parts := strings.Split(line, "address=")
			if len(parts) > 1 {
				addrFields := strings.Fields(parts[1])
				if len(addrFields) > 0 {
					candidate = addrFields[0]
				}
			}
		}

		if candidate != "" {
			candidate = strings.Trim(candidate, "\"' ,;")
			if cidrRegex.MatchString(candidate) && !isPrivateIP(candidate) {
				targets = append(targets, candidate)
			}
		}
	}

	return targets
}

// normalizeCIDR: 规范化 CIDR 表示，确保网络地址一致（如 1.2.4.5/24 → 1.2.4.0/24）
func normalizeCIDR(cidr string) string {
	if !strings.Contains(cidr, "/") {
		cidr += "/32"
	}
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return cidr
	}
	return ipNet.String()
}

// resolveTableID: 从 /etc/iproute2/rt_tables 解析表名对应的数字 ID
// 用于兼容精简系统：当名称映射缺失时，`ip rule show` 输出数字 ID 而非表名，
// 规则匹配需同时比对名称与数字 ID。解析失败返回空字符串。
func resolveTableID(tableName string) string {
	tableName = strings.TrimSpace(tableName)
	if tableName == "" {
		return ""
	}
	// 本身已是数字则直接返回
	if _, err := strconv.Atoi(tableName); err == nil {
		return tableName
	}

	content, err := os.ReadFile(RT_TABLES)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == tableName {
			return fields[0]
		}
	}
	return ""
}

// ensureRtTable: 倒序分配 ID (252 往下)，注册到 /etc/iproute2/rt_tables
func ensureRtTable(tableName string) error {
	if err := ensureRtTablesFile(); err != nil {
		return err
	}

	content, err := os.ReadFile(RT_TABLES)
	if err != nil {
		return err
	}

	lines := strings.Split(string(content), "\n")
	usedIDs := make(map[int]bool)

	for _, line := range lines {
		line = strings.TrimSpace(line)
		// 跳过空行和注释
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			id, _ := strconv.Atoi(fields[0])
			usedIDs[id] = true
			if fields[1] == tableName {
				return nil // 已存在
			}
		}
	}

	// 倒序寻找可用 ID (252, 251, 250...)
	newID := 252
	for usedIDs[newID] && newID > 1 {
		newID--
	}

	if newID <= 1 {
		return fmt.Errorf("无可用路由表 ID")
	}

	// 写入文件
	f, err := os.OpenFile(RT_TABLES, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.WriteString(fmt.Sprintf("%d\t%s\n", newID, tableName))
	return err
}

// ensureRtTablesFile: 当 /etc/iproute2/rt_tables 缺失或为空时，自动初始化为系统默认模板
func ensureRtTablesFile() error {
	info, err := os.Stat(RT_TABLES)
	if err == nil && info.Size() > 0 {
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(RT_TABLES), 0755); err != nil {
		return err
	}

	return os.WriteFile(RT_TABLES, []byte(defaultRtTablesContent), 0644)
}

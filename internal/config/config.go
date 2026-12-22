package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"ebpf-firewall/internal/bpf"
)

// CLI 与守护进程共用的默认路径、权限及运行参数基线。
const (
	DefaultSocketPath       = "/run/ebpf-firewall/daemon.sock"
	DefaultSocketMode       = os.FileMode(0o600)
	DefaultLockFile         = "/run/ebpf-firewall/daemon.lock"
	DefaultLogFile          = "/var/log/ebpf-firewall/daemon.log"
	DefaultLogLevel         = "info"
	DefaultLogFormat        = "text"
	DefaultLogMaxSizeMB     = 100
	DefaultLogMaxBackups    = 5
	DefaultLogMaxAgeDays    = 30
	DefaultTCPriority       = uint16(1)
	DefaultCTGCInterval     = 30 * time.Second
	DefaultShutdownTimeout  = 10 * time.Second
	DefaultWriteLockTimeout = 30 * time.Second
	DefaultCLITimeout       = 10 * time.Second
	DefaultCLIListLimit     = 100

	EnvCLISocket = "EFCTL_SOCKET"
)

// ErrHelp 表示命令行请求打印帮助信息。
var ErrHelp = flag.ErrHelp

// DaemonConfig 定义守护进程 efd 的全套运行参数。
type DaemonConfig struct {
	ShowVersion bool

	SocketPath string
	SocketMode os.FileMode
	LockFile   string

	LogFile       string
	LogLevel      string
	LogFormat     string
	LogMaxSizeMB  int
	LogMaxBackups int
	LogMaxAgeDays int

	TCPriority       uint16
	CTGCInterval     time.Duration
	ShutdownTimeout  time.Duration
	WriteLockTimeout time.Duration

	NicMapSize   uint32
	CTMapSize    uint32
	CT6MapSize   uint32
	AddrMapSize  uint32
	Addr6MapSize uint32
	RuleMapSize  uint32

	TCPTimeout      time.Duration
	TCPCloseTimeout time.Duration
	UDPTimeout      time.Duration
	ICMPTimeout     time.Duration

	DropExcessVlan   bool
	EnableWlHitCount bool
}

// DefaultDaemonConfig 返回与设计文档基线完全一致的守护进程默认配置。
func DefaultDaemonConfig() DaemonConfig {
	return DaemonConfig{
		SocketPath:       DefaultSocketPath,
		SocketMode:       DefaultSocketMode,
		LockFile:         DefaultLockFile,
		LogFile:          DefaultLogFile,
		LogLevel:         DefaultLogLevel,
		LogFormat:        DefaultLogFormat,
		LogMaxSizeMB:     DefaultLogMaxSizeMB,
		LogMaxBackups:    DefaultLogMaxBackups,
		LogMaxAgeDays:    DefaultLogMaxAgeDays,
		TCPriority:       DefaultTCPriority,
		CTGCInterval:     DefaultCTGCInterval,
		ShutdownTimeout:  DefaultShutdownTimeout,
		WriteLockTimeout: DefaultWriteLockTimeout,
		NicMapSize:       bpf.DefaultNicMapSize,
		CTMapSize:        bpf.DefaultCTMapSize,
		CT6MapSize:       bpf.DefaultCT6MapSize,
		AddrMapSize:      bpf.DefaultAddrMapSize,
		Addr6MapSize:     bpf.DefaultAddr6MapSize,
		RuleMapSize:      bpf.DefaultRuleMapSize,
		TCPTimeout:       bpf.DefaultTCPTimeout,
		TCPCloseTimeout:  bpf.DefaultTCPCloseTimeout,
		UDPTimeout:       bpf.DefaultUDPTimeout,
		ICMPTimeout:      bpf.DefaultICMPTimeout,
	}
}

// ToBPFOptions 将守护进程配置转换为 eBPF 加载参数。
func (c DaemonConfig) ToBPFOptions() bpf.Options {
	return bpf.Options{
		NicMapSize:       c.NicMapSize,
		CTMapSize:        c.CTMapSize,
		CT6MapSize:       c.CT6MapSize,
		AddrMapSize:      c.AddrMapSize,
		Addr6MapSize:     c.Addr6MapSize,
		RuleMapSize:      c.RuleMapSize,
		TCPTimeout:       c.TCPTimeout,
		TCPCloseTimeout:  c.TCPCloseTimeout,
		UDPTimeout:       c.UDPTimeout,
		ICMPTimeout:      c.ICMPTimeout,
		DropExcessVlan:   c.DropExcessVlan,
		EnableWlHitCount: c.EnableWlHitCount,
	}
}

// LoadDaemonConfig 按“命令行 Flag > EFD_* 环境变量 > 默认值”的优先级加载并校验守护进程配置。
func LoadDaemonConfig(args []string, getenv func(string) string, helpOut io.Writer) (DaemonConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg := DefaultDaemonConfig()
	if err := applyEnvOverrides(&cfg, getenv); err != nil {
		return DaemonConfig{}, err
	}

	fs := flag.NewFlagSet("efd", flag.ContinueOnError)
	if helpOut != nil {
		fs.SetOutput(helpOut)
	} else {
		fs.SetOutput(io.Discard)
	}

	var showVersionShort bool
	socketModeStr := fmt.Sprintf("%#o", uint32(cfg.SocketMode))
	tcPriorityVal := uint(cfg.TCPriority)
	nicMapSize := uint(cfg.NicMapSize)
	ctMapSize := uint(cfg.CTMapSize)
	ct6MapSize := uint(cfg.CT6MapSize)
	addrMapSize := uint(cfg.AddrMapSize)
	addr6MapSize := uint(cfg.Addr6MapSize)
	ruleMapSize := uint(cfg.RuleMapSize)

	fs.BoolVar(&cfg.ShowVersion, "version", false, "打印版本信息并退出")
	fs.BoolVar(&showVersionShort, "v", false, "打印版本信息并退出")
	fs.StringVar(&cfg.SocketPath, "socket", cfg.SocketPath, "UDS 监听路径 (env: EFD_SOCKET)")
	fs.StringVar(&socketModeStr, "socket-mode", socketModeStr, "UDS Socket 八进制文件权限 (env: EFD_SOCKET_MODE)")
	fs.StringVar(&cfg.LockFile, "lock-file", cfg.LockFile, "单实例文件锁路径 (env: EFD_LOCK_FILE)")
	fs.StringVar(&cfg.LogFile, "log-file", cfg.LogFile, "日志输出路径，stdout 或 - 表示标准输出 (env: EFD_LOG_FILE)")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "日志级别: debug/info/warn/error (env: EFD_LOG_LEVEL)")
	fs.StringVar(&cfg.LogFormat, "log-format", cfg.LogFormat, "日志格式: text/json (env: EFD_LOG_FORMAT)")
	fs.IntVar(&cfg.LogMaxSizeMB, "log-max-size", cfg.LogMaxSizeMB, "单日志文件轮转上限 MB (env: EFD_LOG_MAX_SIZE)")
	fs.IntVar(&cfg.LogMaxBackups, "log-max-backups", cfg.LogMaxBackups, "保留历史日志备份数 (env: EFD_LOG_MAX_BACKUPS)")
	fs.IntVar(&cfg.LogMaxAgeDays, "log-max-age", cfg.LogMaxAgeDays, "历史日志保留天数 (env: EFD_LOG_MAX_AGE)")
	fs.UintVar(&tcPriorityVal, "tc-priority", tcPriorityVal, "TC clsact 挂载 Filter 优先级 (env: EFD_TC_PRIORITY)")
	fs.DurationVar(&cfg.CTGCInterval, "ct-gc-interval", cfg.CTGCInterval, "连接表后台巡检周期，0 为关闭 (env: EFD_CT_GC_INTERVAL)")
	fs.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", cfg.ShutdownTimeout, "优雅停机等待超时 (env: EFD_SHUTDOWN_TIMEOUT)")
	fs.DurationVar(&cfg.WriteLockTimeout, "write-lock-timeout", cfg.WriteLockTimeout, "写锁排队等待超时阈值 (env: EFD_WRITE_LOCK_TIMEOUT)")
	fs.UintVar(&nicMapSize, "nic-map-size", nicMapSize, "nic_state_map 容量上限 (env: EFD_NIC_MAP_SIZE)")
	fs.UintVar(&ctMapSize, "ct-map-size", ctMapSize, "conntrack_map 容量上限 (env: EFD_CT_MAP_SIZE)")
	fs.UintVar(&ct6MapSize, "ct6-map-size", ct6MapSize, "conntrack6_map IPv6 容量上限 (env: EFD_CT6_MAP_SIZE)")
	fs.UintVar(&addrMapSize, "addr-map-size", addrMapSize, "addr_id_map 容量上限 (env: EFD_ADDR_MAP_SIZE)")
	fs.UintVar(&addr6MapSize, "addr6-map-size", addr6MapSize, "addr6_id_map IPv6 容量上限 (env: EFD_ADDR6_MAP_SIZE)")
	fs.UintVar(&ruleMapSize, "rule-map-size", ruleMapSize, "rule_lpm_map 容量上限 (env: EFD_RULE_MAP_SIZE)")
	fs.DurationVar(&cfg.TCPTimeout, "tcp-timeout", cfg.TCPTimeout, "TCP 活跃连接超时 (env: EFD_TCP_TIMEOUT)")
	fs.DurationVar(&cfg.TCPCloseTimeout, "tcp-close-timeout", cfg.TCPCloseTimeout, "TCP FIN/RST 短超时 (env: EFD_TCP_CLOSE_TIMEOUT)")
	fs.DurationVar(&cfg.UDPTimeout, "udp-timeout", cfg.UDPTimeout, "UDP 连接超时 (env: EFD_UDP_TIMEOUT)")
	fs.DurationVar(&cfg.ICMPTimeout, "icmp-timeout", cfg.ICMPTimeout, "其他无端口协议连接超时（历史命名；ICMP/ICMPv6 已跳过连接表） (env: EFD_ICMP_TIMEOUT)")
	fs.BoolVar(&cfg.DropExcessVlan, "drop-excess-vlan", cfg.DropExcessVlan, "剥离 2 层 VLAN 后仍为 VLAN 标签（3 层及以上）时按畸形包丢弃，测试模式记日志 (env: EFD_DROP_EXCESS_VLAN)")
	fs.BoolVar(&cfg.EnableWlHitCount, "enable-wl-hit-count", cfg.EnableWlHitCount, "启用白名单命中二次查表补记 hit_count，默认关闭以消除热路径二次 LPM 查找 (env: EFD_ENABLE_WL_HIT_COUNT)")

	if err := fs.Parse(args); err != nil {
		return DaemonConfig{}, err
	}
	if fs.NArg() > 0 {
		return DaemonConfig{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	if showVersionShort {
		cfg.ShowVersion = true
	}
	if cfg.ShowVersion {
		return cfg, nil
	}

	mode, err := parseOctalFileMode(socketModeStr)
	if err != nil {
		return DaemonConfig{}, fmt.Errorf("invalid socket-mode %q: %w", socketModeStr, err)
	}
	cfg.SocketMode = mode

	if tcPriorityVal == 0 || tcPriorityVal > 65535 {
		return DaemonConfig{}, fmt.Errorf("invalid tc-priority %d: must be in [1, 65535]", tcPriorityVal)
	}
	cfg.TCPriority = uint16(tcPriorityVal)

	if nicMapSize == 0 || nicMapSize > 0xFFFFFFFF {
		return DaemonConfig{}, fmt.Errorf("invalid nic-map-size %d", nicMapSize)
	}
	if ctMapSize == 0 || ctMapSize > 0xFFFFFFFF {
		return DaemonConfig{}, fmt.Errorf("invalid ct-map-size %d", ctMapSize)
	}
	if ct6MapSize == 0 || ct6MapSize > 0xFFFFFFFF {
		return DaemonConfig{}, fmt.Errorf("invalid ct6-map-size %d", ct6MapSize)
	}
	if addrMapSize == 0 || addrMapSize > 0xFFFFFFFF {
		return DaemonConfig{}, fmt.Errorf("invalid addr-map-size %d", addrMapSize)
	}
	if addr6MapSize == 0 || addr6MapSize > 0xFFFFFFFF {
		return DaemonConfig{}, fmt.Errorf("invalid addr6-map-size %d", addr6MapSize)
	}
	if ruleMapSize == 0 || ruleMapSize > 0xFFFFFFFF {
		return DaemonConfig{}, fmt.Errorf("invalid rule-map-size %d", ruleMapSize)
	}
	cfg.NicMapSize = uint32(nicMapSize)
	cfg.CTMapSize = uint32(ctMapSize)
	cfg.CT6MapSize = uint32(ct6MapSize)
	cfg.AddrMapSize = uint32(addrMapSize)
	cfg.Addr6MapSize = uint32(addr6MapSize)
	cfg.RuleMapSize = uint32(ruleMapSize)

	if err := cfg.Validate(); err != nil {
		return DaemonConfig{}, err
	}
	return cfg, nil
}

// Validate 检查配置字段是否在允许范围内。
func (c DaemonConfig) Validate() error {
	if strings.TrimSpace(c.SocketPath) == "" {
		return errors.New("socket path cannot be empty")
	}
	if strings.TrimSpace(c.LockFile) == "" {
		return errors.New("lock-file path cannot be empty")
	}
	if strings.TrimSpace(c.LogFile) == "" {
		return errors.New("log-file cannot be empty (use stdout or - for standard output)")
	}
	if c.SocketMode == 0 || c.SocketMode > 0o777 {
		return fmt.Errorf("invalid socket-mode %#o", c.SocketMode)
	}

	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid log-level %q: must be debug/info/warn/error", c.LogLevel)
	}

	switch strings.ToLower(c.LogFormat) {
	case "text", "json":
	default:
		return fmt.Errorf("invalid log-format %q: must be text/json", c.LogFormat)
	}

	if c.LogMaxSizeMB < 1 {
		return fmt.Errorf("invalid log-max-size %d: must be >= 1", c.LogMaxSizeMB)
	}
	if c.LogMaxBackups < 0 {
		return fmt.Errorf("invalid log-max-backups %d: must be >= 0", c.LogMaxBackups)
	}
	if c.LogMaxAgeDays < 0 {
		return fmt.Errorf("invalid log-max-age %d: must be >= 0", c.LogMaxAgeDays)
	}
	if c.TCPriority == 0 {
		return errors.New("tc-priority must be >= 1")
	}
	if c.CTGCInterval < 0 {
		return errors.New("ct-gc-interval must be >= 0")
	}
	if c.ShutdownTimeout <= 0 {
		return errors.New("shutdown-timeout must be > 0")
	}
	if c.WriteLockTimeout <= 0 {
		return errors.New("write-lock-timeout must be > 0")
	}
	if c.NicMapSize == 0 || c.CTMapSize == 0 || c.CT6MapSize == 0 || c.AddrMapSize == 0 || c.Addr6MapSize == 0 || c.RuleMapSize == 0 {
		return errors.New("all BPF map capacities must be > 0")
	}
	if c.TCPTimeout <= 0 || c.TCPCloseTimeout <= 0 || c.UDPTimeout <= 0 || c.ICMPTimeout <= 0 {
		return errors.New("all conntrack timeout durations must be > 0")
	}
	return nil
}

func applyEnvOverrides(cfg *DaemonConfig, getenv func(string) string) error {
	setStr := func(key string, dst *string) {
		if v, ok := lookupEnvNonEmpty(getenv, key); ok {
			*dst = v
		}
	}
	setStr("EFD_SOCKET", &cfg.SocketPath)
	setStr("EFD_LOCK_FILE", &cfg.LockFile)
	setStr("EFD_LOG_FILE", &cfg.LogFile)
	setStr("EFD_LOG_LEVEL", &cfg.LogLevel)
	setStr("EFD_LOG_FORMAT", &cfg.LogFormat)

	if v, ok := lookupEnvNonEmpty(getenv, "EFD_SOCKET_MODE"); ok {
		mode, err := parseOctalFileMode(v)
		if err != nil {
			return fmt.Errorf("invalid EFD_SOCKET_MODE %q: %w", v, err)
		}
		cfg.SocketMode = mode
	}
	if err := setEnvInt(getenv, "EFD_LOG_MAX_SIZE", &cfg.LogMaxSizeMB); err != nil {
		return err
	}
	if err := setEnvInt(getenv, "EFD_LOG_MAX_BACKUPS", &cfg.LogMaxBackups); err != nil {
		return err
	}
	if err := setEnvInt(getenv, "EFD_LOG_MAX_AGE", &cfg.LogMaxAgeDays); err != nil {
		return err
	}
	if v, ok := lookupEnvNonEmpty(getenv, "EFD_TC_PRIORITY"); ok {
		p, err := strconv.ParseUint(v, 10, 16)
		if err != nil || p == 0 {
			return fmt.Errorf("invalid EFD_TC_PRIORITY %q", v)
		}
		cfg.TCPriority = uint16(p)
	}
	if err := setEnvDuration(getenv, "EFD_CT_GC_INTERVAL", &cfg.CTGCInterval); err != nil {
		return err
	}
	if err := setEnvDuration(getenv, "EFD_SHUTDOWN_TIMEOUT", &cfg.ShutdownTimeout); err != nil {
		return err
	}
	if err := setEnvDuration(getenv, "EFD_WRITE_LOCK_TIMEOUT", &cfg.WriteLockTimeout); err != nil {
		return err
	}
	if err := setEnvUint32(getenv, "EFD_NIC_MAP_SIZE", &cfg.NicMapSize); err != nil {
		return err
	}
	if err := setEnvUint32(getenv, "EFD_CT_MAP_SIZE", &cfg.CTMapSize); err != nil {
		return err
	}
	if err := setEnvUint32(getenv, "EFD_CT6_MAP_SIZE", &cfg.CT6MapSize); err != nil {
		return err
	}
	if err := setEnvUint32(getenv, "EFD_ADDR_MAP_SIZE", &cfg.AddrMapSize); err != nil {
		return err
	}
	if err := setEnvUint32(getenv, "EFD_ADDR6_MAP_SIZE", &cfg.Addr6MapSize); err != nil {
		return err
	}
	if err := setEnvUint32(getenv, "EFD_RULE_MAP_SIZE", &cfg.RuleMapSize); err != nil {
		return err
	}
	if err := setEnvDuration(getenv, "EFD_TCP_TIMEOUT", &cfg.TCPTimeout); err != nil {
		return err
	}
	if err := setEnvDuration(getenv, "EFD_TCP_CLOSE_TIMEOUT", &cfg.TCPCloseTimeout); err != nil {
		return err
	}
	if err := setEnvDuration(getenv, "EFD_UDP_TIMEOUT", &cfg.UDPTimeout); err != nil {
		return err
	}
	if err := setEnvDuration(getenv, "EFD_ICMP_TIMEOUT", &cfg.ICMPTimeout); err != nil {
		return err
	}
	if v, ok := lookupEnvNonEmpty(getenv, "EFD_DROP_EXCESS_VLAN"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid EFD_DROP_EXCESS_VLAN %q: %w", v, err)
		}
		cfg.DropExcessVlan = b
	}
	if v, ok := lookupEnvNonEmpty(getenv, "EFD_ENABLE_WL_HIT_COUNT"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid EFD_ENABLE_WL_HIT_COUNT %q: %w", v, err)
		}
		cfg.EnableWlHitCount = b
	}
	return nil
}

func lookupEnvNonEmpty(getenv func(string) string, key string) (string, bool) {
	v := strings.TrimSpace(getenv(key))
	return v, v != ""
}

func parseOctalFileMode(s string) (os.FileMode, error) {
	v := strings.TrimSpace(s)
	v = strings.TrimPrefix(v, "0o")
	v = strings.TrimPrefix(v, "0O")
	n, err := strconv.ParseUint(v, 8, 32)
	if err != nil {
		return 0, err
	}
	if n == 0 || n > 0o777 {
		return 0, fmt.Errorf("mode %#o out of [0001, 0777]", n)
	}
	return os.FileMode(n), nil
}

func setEnvInt(getenv func(string) string, key string, dst *int) error {
	v, ok := lookupEnvNonEmpty(getenv, key)
	if !ok {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", key, v, err)
	}
	*dst = n
	return nil
}

func setEnvUint32(getenv func(string) string, key string, dst *uint32) error {
	v, ok := lookupEnvNonEmpty(getenv, key)
	if !ok {
		return nil
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", key, v, err)
	}
	*dst = uint32(n)
	return nil
}

func setEnvDuration(getenv func(string) string, key string, dst *time.Duration) error {
	v, ok := lookupEnvNonEmpty(getenv, key)
	if !ok {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", key, v, err)
	}
	*dst = d
	return nil
}

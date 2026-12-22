package config

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoadDaemonConfigDefaultsAndPrecedence(t *testing.T) {
	// getenv=nil 时应回退到进程环境变量，先清空可能冲突的变量或单独验证 nil getenv Help。
	cfg, err := LoadDaemonConfig(nil, func(string) string { return "" }, nil)
	if err != nil {
		t.Fatalf("defaults load failed: %v", err)
	}
	if cfg.SocketPath != DefaultSocketPath || cfg.SocketMode != 0o600 ||
		cfg.LogFormat != "text" || cfg.TCPriority != 1 || cfg.CTGCInterval != 30*time.Second ||
		cfg.CT6MapSize != 262144 || cfg.Addr6MapSize != 1048576 || cfg.DropExcessVlan || cfg.EnableWlHitCount {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	envMap := map[string]string{
		"EFD_SOCKET":              "/tmp/test-efd.sock",
		"EFD_SOCKET_MODE":         "0O660",
		"EFD_LOG_LEVEL":           "debug",
		"EFD_LOG_FORMAT":          "json",
		"EFD_LOG_MAX_SIZE":        "50",
		"EFD_LOG_MAX_BACKUPS":     "3",
		"EFD_LOG_MAX_AGE":         "7",
		"EFD_TC_PRIORITY":         "10",
		"EFD_CT_GC_INTERVAL":      "45s",
		"EFD_NIC_MAP_SIZE":        "512",
		"EFD_CT6_MAP_SIZE":        "4096",
		"EFD_ADDR6_MAP_SIZE":      "8192",
		"EFD_TCP_TIMEOUT":         "10m",
		"EFD_DROP_EXCESS_VLAN":    "true",
		"EFD_ENABLE_WL_HIT_COUNT": "true",
	}
	getenv := func(k string) string { return envMap[k] }

	// Flag 应覆盖环境变量。
	cfg, err = LoadDaemonConfig([]string{
		"--socket", "/tmp/flag-efd.sock",
		"--log-format", "text",
		"--tc-priority", "20",
	}, getenv, nil)
	if err != nil {
		t.Fatalf("flag+env load failed: %v", err)
	}
	if cfg.SocketPath != "/tmp/flag-efd.sock" {
		t.Fatalf("SocketPath = %q, want /tmp/flag-efd.sock", cfg.SocketPath)
	}
	if cfg.SocketMode != os.FileMode(0o660) {
		t.Fatalf("SocketMode = %#o, want 0660", cfg.SocketMode)
	}
	if cfg.LogLevel != "debug" || cfg.LogFormat != "text" {
		t.Fatalf("unexpected log config: level=%s format=%s", cfg.LogLevel, cfg.LogFormat)
	}
	if cfg.LogMaxSizeMB != 50 || cfg.LogMaxBackups != 3 || cfg.LogMaxAgeDays != 7 {
		t.Fatalf("unexpected log rotation config: %+v", cfg)
	}
	if cfg.TCPriority != 20 || cfg.CTGCInterval != 45*time.Second || cfg.NicMapSize != 512 ||
		cfg.CT6MapSize != 4096 || cfg.Addr6MapSize != 8192 || cfg.TCPTimeout != 10*time.Minute ||
		!cfg.DropExcessVlan || !cfg.EnableWlHitCount {
		t.Fatalf("unexpected overrides: %+v", cfg)
	}
	cfgFalse, err := LoadDaemonConfig([]string{"--drop-excess-vlan=false", "--enable-wl-hit-count=false"}, getenv, nil)
	if err != nil || cfgFalse.DropExcessVlan || cfgFalse.EnableWlHitCount {
		t.Fatalf("flag override false failed: (%+v, %v)", cfgFalse, err)
	}
}

func TestToBPFOptionsAndHelpOutput(t *testing.T) {
	cfg := DefaultDaemonConfig()
	cfg.NicMapSize = 111
	cfg.CTMapSize = 222
	cfg.CT6MapSize = 223
	cfg.AddrMapSize = 333
	cfg.Addr6MapSize = 334
	cfg.RuleMapSize = 444
	cfg.TCPTimeout = 12 * time.Second
	cfg.TCPCloseTimeout = 3 * time.Second
	cfg.UDPTimeout = 4 * time.Second
	cfg.ICMPTimeout = 5 * time.Second
	cfg.DropExcessVlan = true
	cfg.EnableWlHitCount = true

	opts := cfg.ToBPFOptions()
	if opts.NicMapSize != 111 || opts.CTMapSize != 222 || opts.CT6MapSize != 223 ||
		opts.AddrMapSize != 333 || opts.Addr6MapSize != 334 || opts.RuleMapSize != 444 {
		t.Fatalf("unexpected map sizes in ToBPFOptions: %+v", opts)
	}
	if opts.TCPTimeout != 12*time.Second || opts.TCPCloseTimeout != 3*time.Second ||
		opts.UDPTimeout != 4*time.Second || opts.ICMPTimeout != 5*time.Second ||
		!opts.DropExcessVlan || !opts.EnableWlHitCount {
		t.Fatalf("unexpected timeouts in ToBPFOptions: %+v", opts)
	}

	var helpBuf bytes.Buffer
	_, err := LoadDaemonConfig([]string{"--help"}, nil, &helpBuf)
	if !errors.Is(err, ErrHelp) {
		t.Fatalf("expected ErrHelp, got %v", err)
	}
	if !strings.Contains(helpBuf.String(), "Usage of efd") {
		t.Fatalf("expected help output, got %q", helpBuf.String())
	}
}

func TestLoadDaemonConfigValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{name: "bad log format", args: []string{"--log-format", "yaml"}},
		{name: "bad log level", args: []string{"--log-level", "trace"}},
		{name: "zero priority", args: []string{"--tc-priority", "0"}},
		{name: "priority too big", args: []string{"--tc-priority", "70000"}},
		{name: "bad socket mode", args: []string{"--socket-mode", "999"}},
		{name: "zero socket mode", args: []string{"--socket-mode", "0"}},
		{name: "zero nic map size", args: []string{"--nic-map-size", "0"}},
		{name: "zero ct map size", args: []string{"--ct-map-size", "0"}},
		{name: "zero ct6 map size", args: []string{"--ct6-map-size", "0"}},
		{name: "zero addr map size", args: []string{"--addr-map-size", "0"}},
		{name: "zero addr6 map size", args: []string{"--addr6-map-size", "0"}},
		{name: "zero rule map size", args: []string{"--rule-map-size", "0"}},
		{name: "negative gc interval", args: []string{"--ct-gc-interval", "-1s"}},
		{name: "empty socket", args: []string{"--socket", "   "}},
		{name: "empty lock file", args: []string{"--lock-file", ""}},
		{name: "empty log file", args: []string{"--log-file", " "}},
		{name: "bad env socket mode", env: map[string]string{"EFD_SOCKET_MODE": "0888"}},
		{name: "bad env log max size", env: map[string]string{"EFD_LOG_MAX_SIZE": "abc"}},
		{name: "bad env log max backups", env: map[string]string{"EFD_LOG_MAX_BACKUPS": "nope"}},
		{name: "bad env log max age", env: map[string]string{"EFD_LOG_MAX_AGE": "nope"}},
		{name: "bad env tc priority", env: map[string]string{"EFD_TC_PRIORITY": "0"}},
		{name: "bad env gc interval", env: map[string]string{"EFD_CT_GC_INTERVAL": "bad"}},
		{name: "bad env shutdown timeout", env: map[string]string{"EFD_SHUTDOWN_TIMEOUT": "bad"}},
		{name: "bad env write lock timeout", env: map[string]string{"EFD_WRITE_LOCK_TIMEOUT": "bad"}},
		{name: "bad env nic map size", env: map[string]string{"EFD_NIC_MAP_SIZE": "-1"}},
		{name: "bad env ct map size", env: map[string]string{"EFD_CT_MAP_SIZE": "abc"}},
		{name: "bad env ct6 map size", env: map[string]string{"EFD_CT6_MAP_SIZE": "abc"}},
		{name: "bad env addr map size", env: map[string]string{"EFD_ADDR_MAP_SIZE": "abc"}},
		{name: "bad env addr6 map size", env: map[string]string{"EFD_ADDR6_MAP_SIZE": "abc"}},
		{name: "bad env rule map size", env: map[string]string{"EFD_RULE_MAP_SIZE": "abc"}},
		{name: "bad env tcp timeout", env: map[string]string{"EFD_TCP_TIMEOUT": "invalid"}},
		{name: "bad env tcp close timeout", env: map[string]string{"EFD_TCP_CLOSE_TIMEOUT": "invalid"}},
		{name: "bad env udp timeout", env: map[string]string{"EFD_UDP_TIMEOUT": "invalid"}},
		{name: "bad env icmp timeout", env: map[string]string{"EFD_ICMP_TIMEOUT": "invalid"}},
		{name: "bad env drop excess vlan", env: map[string]string{"EFD_DROP_EXCESS_VLAN": "maybe"}},
		{name: "bad env enable wl hit count", env: map[string]string{"EFD_ENABLE_WL_HIT_COUNT": "maybe"}},
		{name: "positional args", args: []string{"extra"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string { return tc.env[k] }
			if _, err := LoadDaemonConfig(tc.args, getenv, nil); err == nil {
				t.Fatalf("expected error for case %s, got nil", tc.name)
			}
		})
	}
}

func TestDaemonConfigValidateDirectBoundaries(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*DaemonConfig)
	}{
		{name: "empty socket", mutate: func(c *DaemonConfig) { c.SocketPath = " " }},
		{name: "empty lock", mutate: func(c *DaemonConfig) { c.LockFile = "" }},
		{name: "empty log", mutate: func(c *DaemonConfig) { c.LogFile = "" }},
		{name: "socket mode zero", mutate: func(c *DaemonConfig) { c.SocketMode = 0 }},
		{name: "socket mode overflow", mutate: func(c *DaemonConfig) { c.SocketMode = 0o1000 }},
		{name: "log max size < 1", mutate: func(c *DaemonConfig) { c.LogMaxSizeMB = 0 }},
		{name: "log max backups < 0", mutate: func(c *DaemonConfig) { c.LogMaxBackups = -1 }},
		{name: "log max age < 0", mutate: func(c *DaemonConfig) { c.LogMaxAgeDays = -1 }},
		{name: "tc priority 0", mutate: func(c *DaemonConfig) { c.TCPriority = 0 }},
		{name: "shutdown timeout <= 0", mutate: func(c *DaemonConfig) { c.ShutdownTimeout = 0 }},
		{name: "write lock timeout <= 0", mutate: func(c *DaemonConfig) { c.WriteLockTimeout = -time.Second }},
		{name: "nic map size 0", mutate: func(c *DaemonConfig) { c.NicMapSize = 0 }},
		{name: "ct map size 0", mutate: func(c *DaemonConfig) { c.CTMapSize = 0 }},
		{name: "ct6 map size 0", mutate: func(c *DaemonConfig) { c.CT6MapSize = 0 }},
		{name: "addr map size 0", mutate: func(c *DaemonConfig) { c.AddrMapSize = 0 }},
		{name: "addr6 map size 0", mutate: func(c *DaemonConfig) { c.Addr6MapSize = 0 }},
		{name: "rule map size 0", mutate: func(c *DaemonConfig) { c.RuleMapSize = 0 }},
		{name: "tcp timeout <= 0", mutate: func(c *DaemonConfig) { c.TCPTimeout = 0 }},
		{name: "tcp close timeout <= 0", mutate: func(c *DaemonConfig) { c.TCPCloseTimeout = 0 }},
		{name: "udp timeout <= 0", mutate: func(c *DaemonConfig) { c.UDPTimeout = 0 }},
		{name: "icmp timeout <= 0", mutate: func(c *DaemonConfig) { c.ICMPTimeout = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultDaemonConfig()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected Validate error for %s", tc.name)
			}
		})
	}
}

func TestLoadDaemonConfigVersionFlag(t *testing.T) {
	cfg, err := LoadDaemonConfig([]string{"-v"}, func(string) string { return "" }, nil)
	if err != nil {
		t.Fatalf("version flag failed: %v", err)
	}
	if !cfg.ShowVersion {
		t.Fatal("expected ShowVersion=true")
	}
}

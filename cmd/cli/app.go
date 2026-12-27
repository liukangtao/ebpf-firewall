package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/model"
	firewallv1 "ebpf-firewall/internal/pb/firewall/v1"
	"ebpf-firewall/internal/version"
)

type dialerFunc func(ctx context.Context, socketPath string) (*grpc.ClientConn, error)

type app struct {
	out    io.Writer
	errOut io.Writer
	getenv func(string) string
	ifaces IfaceResolver
	dial   dialerFunc

	socketFlag string
	timeout    time.Duration
}

func defaultDialer(_ context.Context, socketPath string) (*grpc.ClientConn, error) {
	// 预先探测本地 UDS 文件与访问权限，确保缺失/权限不足准确归类为通信错误（退出码 3）。
	if _, err := os.Stat(socketPath); err != nil {
		return nil, commErrorf("cannot access daemon socket %s: %w", socketPath, err)
	}
	conn, err := grpc.NewClient(
		"unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		}),
	)
	if err != nil {
		return nil, commErrorf("connect daemon socket %s: %w", socketPath, err)
	}
	return conn, nil
}

func newApp(out, errOut io.Writer, getenv func(string) string, ifaces IfaceResolver, dial dialerFunc) *app {
	if getenv == nil {
		getenv = os.Getenv
	}
	if ifaces == nil {
		ifaces = osIfaceResolver{}
	}
	if dial == nil {
		dial = defaultDialer
	}
	return &app{
		out:    out,
		errOut: errOut,
		getenv: getenv,
		ifaces: ifaces,
		dial:   dial,
	}
}

func (a *app) resolveSocketPath() string {
	if v := strings.TrimSpace(a.socketFlag); v != "" {
		return v
	}
	if v := strings.TrimSpace(a.getenv(config.EnvCLISocket)); v != "" {
		return v
	}
	return config.DefaultSocketPath
}

func (a *app) withClient(ctx context.Context, applyTimeout bool, fn func(context.Context, firewallv1.FirewallServiceClient) error) error {
	if applyTimeout {
		if a.timeout <= 0 {
			return syntaxErrorf("invalid --timeout %s: must be > 0", a.timeout)
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.timeout)
		defer cancel()
	}

	conn, err := a.dial(ctx, a.resolveSocketPath())
	if err != nil {
		return wrapRPCError(err)
	}
	defer conn.Close()

	cli := firewallv1.NewFirewallServiceClient(conn)
	if err := fn(ctx, cli); err != nil {
		return wrapRPCError(err)
	}
	return nil
}

func (a *app) resolveRequiredNic(name string) (uint32, error) {
	idx, err := a.ifaces.ResolveIndex(name)
	if err != nil {
		return 0, syntaxErrorf("%v", err)
	}
	return idx, nil
}

func (a *app) buildRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "efctl",
		Short:         "ebpf-firewall 命令行运维与排障工具",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.SetOut(a.out)
	root.SetErr(a.errOut)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return syntaxErrorf("%v", err)
	})

	root.PersistentFlags().StringVar(&a.socketFlag, "socket", "", fmt.Sprintf("守护进程 UDS 路径 (env: %s, 默认 %s)", config.EnvCLISocket, config.DefaultSocketPath))
	root.PersistentFlags().DurationVar(&a.timeout, "timeout", config.DefaultCLITimeout, "单次控制面请求超时")

	root.AddCommand(
		a.newVersionCmd(),
		a.newStatusCmd(),
		a.newNicCmd(),
		a.newRuleCmd(),
		a.newLogCmd(),
		a.newDebugCmd(),
	)
	return root
}

func (a *app) newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "打印 efctl 版本、Commit 与构建时间",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			fmt.Fprintln(a.out, version.String("efctl"))
			return nil
		},
	}
}

func (a *app) newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "查看守护进程健康态、Map 使用率与已挂载网卡概要",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withClient(cmd.Context(), true, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				resp, err := cli.GetStatus(ctx, &firewallv1.GetStatusRequest{})
				if err != nil {
					return err
				}
				started := time.Unix(0, resp.StartedAtUnixNs).Format(time.RFC3339)
				fmt.Fprintf(a.out, "Ready:   %v\n", resp.Ready)
				fmt.Fprintf(a.out, "Version: %s\n", resp.Version)
				fmt.Fprintf(a.out, "Started: %s\n\n", started)

				tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
				fmt.Fprintln(tw, "MAP\tUSED\tCAPACITY")
				for _, m := range resp.MapUsages {
					fmt.Fprintf(tw, "%s\t%d\t%d\n", m.Name, m.Used, m.Capacity)
				}
				_ = tw.Flush()

				fmt.Fprintln(a.out)
				a.printNicTable(resp.Nics)
				return nil
			})
		},
	}
}

func (a *app) newNicCmd() *cobra.Command {
	nicCmd := &cobra.Command{
		Use:   "nic",
		Short: "管理网卡挂载与运行模式",
	}
	nicCmd.AddCommand(
		a.newNicListCmd(),
		a.newNicAttachCmd(),
		a.newNicDetachCmd(),
		a.newNicModeCmd(),
	)
	return nicCmd
}

func (a *app) newNicListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "列出所有已挂载网卡及规则数量",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.withClient(cmd.Context(), true, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				resp, err := cli.GetStatus(ctx, &firewallv1.GetStatusRequest{})
				if err != nil {
					return err
				}
				a.printNicTable(resp.Nics)
				return nil
			})
		},
	}
}

func (a *app) newNicAttachCmd() *cobra.Command {
	var nicName, modeStr string
	var swapDirection bool
	cmd := &cobra.Command{
		Use:   "attach",
		Short: "挂载指定网卡（默认建设模式 setup）",
		Long: "挂载指定网卡并初始化运行模式（双栈共用同一模式）。\n" +
			"注意：IPv6 与 IPv4 严格对称管控；白名单模式（whitelist）下 icmpv6（协议号 58）不会自动放行，可通过 --icmp-type 精确放行 NDP（133~136）及 PTB（2）避免断网（NDP 133~137 会校验 Hop Limit == 255）。",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ifindex, err := a.resolveRequiredNic(nicName)
			if err != nil {
				return err
			}
			mode := model.ModeSetup
			if modeStr != "" {
				mode, err = model.ParseNicMode(modeStr)
				if err != nil {
					return syntaxErrorf("%v", err)
				}
			}

			return a.withClient(cmd.Context(), true, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				resp, err := cli.AttachNic(ctx, &firewallv1.AttachNicRequest{
					Ifindex:       ifindex,
					Mode:          mode.ToProto(),
					SwapDirection: swapDirection,
				})
				if err != nil {
					return err
				}
				fmt.Fprintf(a.out, "已挂载网卡 %s（模式: %s, 方向视角: %s）\n",
					nicName, formatProtoMode(resp.Nic.Mode), formatDirView(resp.Nic.SwapDirection))
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&nicName, "nic", "", "目标网卡名（如 eth0）")
	cmd.Flags().StringVar(&modeStr, "mode", "setup", "初始运行模式: setup/blacklist-test/whitelist-test/blacklist/whitelist")
	cmd.Flags().BoolVar(&swapDirection, "swap-direction", false, "互换 ingress/egress 挂载入口（用于宿主机挂载容器 veth 等对端视角场景）")
	_ = cmd.MarkFlagRequired("nic")
	return cmd
}

func (a *app) newNicDetachCmd() *cobra.Command {
	var nicName string
	cmd := &cobra.Command{
		Use:   "detach",
		Short: "卸载指定网卡并清理该网卡全部规则",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ifindex, err := a.resolveRequiredNic(nicName)
			if err != nil {
				return err
			}
			return a.withClient(cmd.Context(), true, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				if _, err := cli.DetachNic(ctx, &firewallv1.DetachNicRequest{Ifindex: ifindex}); err != nil {
					return err
				}
				fmt.Fprintf(a.out, "已卸载网卡 %s\n", nicName)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&nicName, "nic", "", "目标网卡名（如 eth0）")
	_ = cmd.MarkFlagRequired("nic")
	return cmd
}

func (a *app) newNicModeCmd() *cobra.Command {
	var nicName, modeStr string
	cmd := &cobra.Command{
		Use:   "mode",
		Short: "切换指定网卡运行模式",
		Long: "在 5 种运行模式间切换（IPv4/IPv6 双栈共用）。\n" +
			"注意：切入白名单模式（whitelist）时，icmpv6（协议号 58）不会自动放行，可通过 --icmp-type 精确放行 NDP（133~136）及 PTB（2）以避免断网（NDP 133~137 会校验 Hop Limit == 255）。",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ifindex, err := a.resolveRequiredNic(nicName)
			if err != nil {
				return err
			}
			mode, err := model.ParseNicMode(modeStr)
			if err != nil {
				return syntaxErrorf("%v", err)
			}
			return a.withClient(cmd.Context(), true, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				resp, err := cli.SetNicMode(ctx, &firewallv1.SetNicModeRequest{
					Ifindex: ifindex,
					Mode:    mode.ToProto(),
				})
				if err != nil {
					return err
				}
				fmt.Fprintf(a.out, "网卡 %s 已切换为 %s（黑名单: %d, 白名单: %d）\n",
					nicName, formatProtoMode(resp.Nic.Mode), resp.Nic.BlacklistCount, resp.Nic.WhitelistCount)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&nicName, "nic", "", "目标网卡名")
	cmd.Flags().StringVar(&modeStr, "mode", "", "目标模式: setup/blacklist-test/whitelist-test/blacklist/whitelist")
	_ = cmd.MarkFlagRequired("nic")
	_ = cmd.MarkFlagRequired("mode")
	return cmd
}

func (a *app) newRuleCmd() *cobra.Command {
	ruleCmd := &cobra.Command{
		Use:   "rule",
		Short: "管理防火墙单条规则与查询原始规则",
	}
	ruleCmd.AddCommand(
		a.newRuleSetCmd(),
		a.newRuleDelCmd(),
		a.newRuleListCmd(),
	)
	return ruleCmd
}

func (a *app) newRuleSetCmd() *cobra.Command {
	var nicName, listStr, dirStr, cidrStr, protoStr, dportStr string
	var ruleID uint64
	icmpType := -1
	icmpCode := -1

	cmd := &cobra.Command{
		Use:   "set",
		Short: "新增或按同网卡 Rule ID 覆盖单条规则",
		Long: "新增或覆盖指定网卡上的单条规则（Rule ID 在同网卡内全局唯一，不区分 IPv4/IPv6）。\n" +
			"注意：白名单模式下 icmpv6（协议号 58）不会自动放行，建议用 --icmp-type 精确放行 NDP（133=RS,134=RA,135=NS,136=NA）及 PTB（2）；NDP（133~137）会强制校验 Hop Limit == 255。\n" +
			"映射地址规则：单地址或掩码 >= /96 的 ::ffff: 映射网段无损转为 IPv4，掩码 < /96 保留为 IPv6 并清零主机位。",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if ruleID == 0 {
				return syntaxErrorf("--id must be > 0")
			}
			ifindex, err := a.resolveRequiredNic(nicName)
			if err != nil {
				return err
			}
			lt, err := model.ParseListType(listStr)
			if err != nil {
				return syntaxErrorf("%v", err)
			}
			dir, err := model.ParseDirection(dirStr)
			if err != nil {
				return syntaxErrorf("%v", err)
			}
			fam, ip4, ip6, plen, err := model.ParseCIDR(cidrStr)
			if err != nil {
				return syntaxErrorf("%v", err)
			}
			var proto model.Protocol
			anyProtocol := strings.EqualFold(strings.TrimSpace(protoStr), "any")
			hasICMPType := cmd.Flags().Changed("icmp-type")
			hasICMPCode := cmd.Flags().Changed("icmp-code")
			var portStart, portEnd uint16

			if anyProtocol {
				if cmd.Flags().Changed("dport") {
					return syntaxErrorf("--proto any cannot be used together with --dport")
				}
				if hasICMPType || hasICMPCode {
					return syntaxErrorf("--proto any cannot be used together with --icmp-type/--icmp-code")
				}
			} else {
				proto, err = model.ParseProtocol(protoStr)
				if err != nil {
					return syntaxErrorf("%v", err)
				}
				if hasICMPType || hasICMPCode {
					if !proto.HasICMPTypeCode() {
						return syntaxErrorf("--icmp-type/--icmp-code only allowed for icmp(1) or icmpv6(58)")
					}
					if cmd.Flags().Changed("dport") {
						return syntaxErrorf("--icmp-type/--icmp-code cannot be used together with --dport")
					}
					if hasICMPCode && !hasICMPType {
						return syntaxErrorf("--icmp-code requires --icmp-type")
					}
					if hasICMPType && (icmpType < 0 || icmpType > 255) {
						return syntaxErrorf("invalid --icmp-type %d: must be in [0, 255]", icmpType)
					}
					if hasICMPCode && (icmpCode < 0 || icmpCode > 255) {
						return syntaxErrorf("invalid --icmp-code %d: must be in [0, 255]", icmpCode)
					}
				}
				if proto.HasPorts() {
					if strings.TrimSpace(dportStr) == "" {
						return syntaxErrorf("--dport is required for port-based protocols (e.g. tcp/udp/sctp/dccp/udplite; supports 80, 1000-2000, any)")
					}
					portStart, portEnd, err = model.ParsePortRange(dportStr)
					if err != nil {
						return syntaxErrorf("%v", err)
					}
				}
			}

			rule := model.Rule{
				RuleID:       ruleID,
				Ifindex:      ifindex,
				ListType:     lt,
				Direction:    dir,
				Family:       fam,
				PeerIP:       ip4,
				PeerIPv6:     ip6,
				PrefixLen:    plen,
				Protocol:     proto,
				AnyProtocol:  anyProtocol,
				DstPortStart: portStart,
				DstPortEnd:   portEnd,
				HasICMPType:  hasICMPType,
				HasICMPCode:  hasICMPCode,
			}
			if hasICMPType {
				rule.ICMPType = uint8(icmpType)
			}
			if hasICMPCode {
				rule.ICMPCode = uint8(icmpCode)
			}

			return a.withClient(cmd.Context(), true, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				stream, err := cli.BatchApplyRules(ctx)
				if err != nil {
					return err
				}
				if err := stream.Send(&firewallv1.BatchApplyRulesRequest{
					Ifindex:     ifindex,
					UpsertRules: []*firewallv1.Rule{rule.ToProto()},
					Commit:      true,
				}); err != nil {
					return err
				}
				resp, err := stream.CloseAndRecv()
				if err != nil {
					return err
				}
				fmt.Fprintf(a.out, "已设置网卡 %s 规则 ID=%d（当前黑名单: %d, 白名单: %d）\n",
					nicName, ruleID, resp.Nic.BlacklistCount, resp.Nic.WhitelistCount)
				return nil
			})
		},
	}

	cmd.Flags().StringVar(&nicName, "nic", "", "目标网卡名")
	cmd.Flags().Uint64Var(&ruleID, "id", 0, "规则 ID（单网卡内唯一，同 ID 覆盖）")
	cmd.Flags().StringVar(&listStr, "list", "", "名单类型: black/white")
	cmd.Flags().StringVar(&dirStr, "dir", "", "方向: ingress/egress")
	cmd.Flags().StringVar(&cidrStr, "cidr", "", "对端 IPv4/IPv6 或 CIDR（如 10.0.0.0/24、2001:db8::/32、::/0）")
	cmd.Flags().StringVar(&protoStr, "proto", "", "协议: any、已知协议名（tcp/udp/icmp/icmpv6/sctp/dccp/udplite/gre/esp/ah/igmp/egp/ospf/vrrp/ipip）或 IANA 协议号（1-255）")
	cmd.Flags().StringVar(&dportStr, "dport", "", "目的端口或区间（如 80、1000-2000、any；无端口协议省略）")
	cmd.Flags().IntVar(&icmpType, "icmp-type", -1, "可选 ICMP/ICMPv6 Type（0-255，仅 icmp/icmpv6；如 133=RS,134=RA,135=NS,136=NA,137=Redirect,2=PTB）")
	cmd.Flags().IntVar(&icmpCode, "icmp-code", -1, "可选 ICMP/ICMPv6 Code（0-255，须同时指定 --icmp-type）")

	_ = cmd.MarkFlagRequired("nic")
	_ = cmd.MarkFlagRequired("id")
	_ = cmd.MarkFlagRequired("list")
	_ = cmd.MarkFlagRequired("dir")
	_ = cmd.MarkFlagRequired("cidr")
	_ = cmd.MarkFlagRequired("proto")
	return cmd
}

func (a *app) newRuleDelCmd() *cobra.Command {
	var nicName string
	var ruleID uint64
	cmd := &cobra.Command{
		Use:   "del",
		Short: "按 Rule ID 删除指定网卡的单条规则",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if ruleID == 0 {
				return syntaxErrorf("--id must be > 0")
			}
			ifindex, err := a.resolveRequiredNic(nicName)
			if err != nil {
				return err
			}

			return a.withClient(cmd.Context(), true, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				stream, err := cli.BatchApplyRules(ctx)
				if err != nil {
					return err
				}
				if err := stream.Send(&firewallv1.BatchApplyRulesRequest{
					Ifindex:       ifindex,
					DeleteRuleIds: []uint64{ruleID},
					Commit:        true,
				}); err != nil {
					return err
				}
				resp, err := stream.CloseAndRecv()
				if err != nil {
					return err
				}
				fmt.Fprintf(a.out, "已删除网卡 %s 规则 ID=%d（实际删除: %d，当前黑名单: %d, 白名单: %d）\n",
					nicName, ruleID, resp.DeletedCount, resp.Nic.BlacklistCount, resp.Nic.WhitelistCount)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&nicName, "nic", "", "目标网卡名")
	cmd.Flags().Uint64Var(&ruleID, "id", 0, "待删除的规则 ID")
	_ = cmd.MarkFlagRequired("nic")
	_ = cmd.MarkFlagRequired("id")
	return cmd
}

func (a *app) newRuleListCmd() *cobra.Command {
	var nicName, listStr, dirStr string
	var limit int
	var showAll bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "查看守护进程持有的原始下发规则",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			effLimit, err := resolveListLimit(cmd, limit, showAll)
			if err != nil {
				return err
			}
			ifindex, err := a.resolveRequiredNic(nicName)
			if err != nil {
				return err
			}

			req := &firewallv1.ListRulesRequest{Ifindex: ifindex}
			if listStr != "" {
				lt, err := model.ParseListType(listStr)
				if err != nil {
					return syntaxErrorf("%v", err)
				}
				req.ListType = lt.ToProto()
			}
			if dirStr != "" {
				d, err := model.ParseDirection(dirStr)
				if err != nil {
					return syntaxErrorf("%v", err)
				}
				req.Direction = d.ToProto()
			}

			return a.withClient(cmd.Context(), false, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				streamCtx, cancel := context.WithCancel(ctx)
				defer cancel()

				stream, err := cli.ListRules(streamCtx, req)
				if err != nil {
					return err
				}

				tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tNIC\tLIST\tDIR\tCIDR\tPROTO\tDPORT/ICMP")

				var shown int
				truncated := false
				for {
					resp, err := stream.Recv()
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						if truncated && (errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled) {
							break
						}
						return err
					}
					for _, r := range resp.Rules {
						if effLimit > 0 && shown >= effLimit {
							truncated = true
							cancel()
							break
						}
						fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
							r.RuleId,
							a.ifaces.ResolveName(r.Ifindex),
							formatProtoList(r.ListType),
							formatProtoDir(r.Direction),
							formatProtoCIDR(r.Family, r.PeerIp, r.PeerIpV6, r.Prefixlen),
							formatRuleProtocol(r.AnyProtocol, r.Protocol),
							formatRuleMatchDisplay(r),
						)
						shown++
					}
					if truncated {
						break
					}
				}
				_ = tw.Flush()
				if shown == 0 {
					fmt.Fprintln(a.out, "（无匹配规则）")
				} else if truncated {
					fmt.Fprintf(a.out, "\n提示: 已展示前 %d 条（结果已截断），查看全部请加 --all 或调整 --limit <N>\n", effLimit)
				}
				return nil
			})
		},
	}

	cmd.Flags().StringVar(&nicName, "nic", "", "目标网卡名")
	cmd.Flags().StringVar(&listStr, "list", "", "按名单过滤: black/white")
	cmd.Flags().StringVar(&dirStr, "dir", "", "按方向过滤: ingress/egress")
	cmd.Flags().IntVar(&limit, "limit", config.DefaultCLIListLimit, "最多显示条数（0 表示不限制）")
	cmd.Flags().BoolVar(&showAll, "all", false, "显示全部规则（与 --limit 互斥）")
	_ = cmd.MarkFlagRequired("nic")
	return cmd
}

func (a *app) newLogCmd() *cobra.Command {
	logCmd := &cobra.Command{
		Use:   "log",
		Short: "订阅查看测试模式阻断日志",
	}
	logCmd.AddCommand(a.newLogWatchCmd())
	return logCmd
}

func (a *app) newLogWatchCmd() *cobra.Command {
	var nicName string
	cmd := &cobra.Command{
		Use:   "watch",
		Short: "实时流式订阅测试模式阻断日志（Ctrl+C 优雅退出）",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ifindex uint32
			if strings.TrimSpace(nicName) != "" {
				var err error
				ifindex, err = a.resolveRequiredNic(nicName)
				if err != nil {
					return err
				}
			}

			sigCtx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			err := a.withClient(sigCtx, false, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				stream, err := cli.SubscribeBlockLogs(ctx, &firewallv1.SubscribeBlockLogsRequest{Ifindex: ifindex})
				if err != nil {
					return err
				}
				for {
					ev, err := stream.Recv()
					if errors.Is(err, io.EOF) || (sigCtx.Err() != nil && (errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled)) {
						return nil
					}
					if err != nil {
						return err
					}
					fmt.Fprintf(a.out, "ts_ns=%d nic=%s dir=%s mode=%s reason=%s proto=%s src=%s dst=%s\n",
						ev.TimestampNs,
						a.ifaces.ResolveName(ev.Ifindex),
						formatProtoDir(ev.Direction),
						formatProtoMode(ev.Mode),
						formatProtoReason(ev.Reason),
						formatProtoProtocol(ev.Protocol),
						formatLogEndpoint(ev.Family, ev.SrcIp, ev.SrcIpV6, ev.SrcPort),
						formatLogEndpoint(ev.Family, ev.DstIp, ev.DstIpV6, ev.DstPort),
					)
				}
			})
			if exitCodeOf(err) == ExitOK || sigCtx.Err() != nil {
				return nil
			}
			return err
		},
	}
	cmd.Flags().StringVar(&nicName, "nic", "", "按网卡名过滤（省略则订阅全部已挂载网卡）")
	return cmd
}

func (a *app) newDebugCmd() *cobra.Command {
	debugCmd := &cobra.Command{
		Use:   "debug",
		Short: "调试与内核态核查命令",
	}
	debugCmd.AddCommand(
		a.newDebugKernelRulesCmd(),
		a.newDebugConntrackCmd(),
	)
	return debugCmd
}

func (a *app) newDebugKernelRulesCmd() *cobra.Command {
	var nicName string
	var limit int
	var showAll bool

	cmd := &cobra.Command{
		Use:   "kernel-rules",
		Short: "直读内核 eBPF Map 状态与拆编后的实际规则条目",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			effLimit, err := resolveListLimit(cmd, limit, showAll)
			if err != nil {
				return err
			}
			var ifindex uint32
			if strings.TrimSpace(nicName) != "" {
				ifindex, err = a.resolveRequiredNic(nicName)
				if err != nil {
					return err
				}
			}

			return a.withClient(cmd.Context(), false, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				streamCtx, cancel := context.WithCancel(ctx)
				defer cancel()

				stream, err := cli.DebugListKernelRules(streamCtx, &firewallv1.DebugListKernelRulesRequest{Ifindex: ifindex})
				if err != nil {
					return err
				}

				tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
				printedHeader := false
				var shown int
				truncated := false

				for {
					resp, err := stream.Recv()
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						if truncated && (errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled) {
							break
						}
						return err
					}

					if len(resp.NicStates) > 0 {
						stTW := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
						fmt.Fprintln(stTW, "NIC\tKERNEL_MODE\tMASK_BITMAP\tIPV6_MASKS\tANY_FLAGS")
						for _, st := range resp.NicStates {
							var bm6 [4]uint32
							for i := 0; i < 4 && i < len(st.Ipv6MaskBitmap); i++ {
								bm6[i] = st.Ipv6MaskBitmap[i]
							}
							fmt.Fprintf(stTW, "%s\t%s\t0x%08x\t%s\t%s\n",
								a.ifaces.ResolveName(st.Ifindex),
								formatProtoMode(st.Mode),
								st.MaskBitmap,
								model.FormatMask6Bitmap(bm6),
								model.FormatNicFlags(uint8(st.Flags)),
							)
						}
						_ = stTW.Flush()
						fmt.Fprintln(a.out)
					}

					if !printedHeader && len(resp.Entries) > 0 {
						fmt.Fprintln(tw, "NIC\tLIST\tDIR\tPROTO\tCIDR\tADDR_ID\tPORT_PREFIX\tHIT_COUNT")
						printedHeader = true
					}

					for _, e := range resp.Entries {
						if effLimit > 0 && shown >= effLimit {
							truncated = true
							cancel()
							break
						}
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%d\n",
							a.ifaces.ResolveName(e.Ifindex),
							formatProtoList(e.ListType),
							formatProtoDir(e.Direction),
							formatRuleProtocol(e.AnyProtocol, e.Protocol),
							formatProtoCIDR(e.Family, e.PeerIp, e.PeerIpV6, e.IpMasklen),
							e.AddrId,
							formatKernelMatchPrefix(e.AnyProtocol, e.Protocol, e.DstPort, e.PortMasklen),
							e.HitCount,
						)
						shown++
					}
					if truncated {
						break
					}
				}
				_ = tw.Flush()
				if shown == 0 {
					fmt.Fprintln(a.out, "（内核 rule_lpm_map 无规则条目）")
				} else if truncated {
					fmt.Fprintf(a.out, "\n提示: 已展示前 %d 条（结果已截断），查看全部请加 --all 或调整 --limit <N>\n", effLimit)
				}
				return nil
			})
		},
	}

	cmd.Flags().StringVar(&nicName, "nic", "", "按网卡名过滤（省略则查看全部已挂载网卡）")
	cmd.Flags().IntVar(&limit, "limit", config.DefaultCLIListLimit, "最多显示条目数（0 表示不限制）")
	cmd.Flags().BoolVar(&showAll, "all", false, "显示全部内核条目（与 --limit 互斥）")
	return cmd
}

func (a *app) newDebugConntrackCmd() *cobra.Command {
	var nicName, protoStr, familyStr string
	var limit int
	var showAll bool

	cmd := &cobra.Command{
		Use:   "conntrack",
		Short: "直读内核 conntrack_map / conntrack6_map 查看归一化连接状态条目",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			effLimit, err := resolveListLimit(cmd, limit, showAll)
			if err != nil {
				return err
			}
			var ifindex uint32
			if strings.TrimSpace(nicName) != "" {
				ifindex, err = a.resolveRequiredNic(nicName)
				if err != nil {
					return err
				}
			}
			var protoFilter uint32
			if strings.TrimSpace(protoStr) != "" {
				p, err := model.ParseProtocol(protoStr)
				if err != nil {
					return syntaxErrorf("%v", err)
				}
				protoFilter = p.ToProto()
			}
			var famProto firewallv1.IpFamily
			if strings.TrimSpace(familyStr) != "" {
				fam, err := model.ParseIpFamily(familyStr)
				if err != nil {
					return syntaxErrorf("%v", err)
				}
				famProto = fam.ToProto()
			}

			req := &firewallv1.DebugListConntrackRequest{
				Ifindex:  ifindex,
				Protocol: protoFilter,
				Limit:    uint32(effLimit),
				Family:   famProto,
			}

			return a.withClient(cmd.Context(), false, func(ctx context.Context, cli firewallv1.FirewallServiceClient) error {
				streamCtx, cancel := context.WithCancel(ctx)
				defer cancel()

				stream, err := cli.DebugListConntrack(streamCtx, req)
				if err != nil {
					return err
				}

				tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
				printedHeader := false
				var shown int
				truncated := false

				for {
					resp, err := stream.Recv()
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						if truncated && (errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled) {
							break
						}
						return err
					}
					if !printedHeader && len(resp.Entries) > 0 {
						fmt.Fprintln(tw, "NIC\tPROTO\tENDPOINT_A\tENDPOINT_B\tSTATE\tIDLE\tTTL")
						printedHeader = true
					}
					for _, e := range resp.Entries {
						if effLimit > 0 && shown >= effLimit {
							truncated = true
							cancel()
							break
						}
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
							a.ifaces.ResolveName(e.Ifindex),
							formatProtoProtocol(e.Protocol),
							formatEndpoint(e.Protocol, e.Family, e.IpA, e.IpAV6, e.PortA),
							formatEndpoint(e.Protocol, e.Family, e.IpB, e.IpBV6, e.PortB),
							formatCTState(e.Flags),
							formatDurationMs(e.IdleMs),
							formatTTLMs(e.TtlMs),
						)
						shown++
					}
					if truncated {
						break
					}
				}
				_ = tw.Flush()
				if shown == 0 {
					fmt.Fprintln(a.out, formatEmptyConntrackMsg(famProto))
				} else if truncated {
					fmt.Fprintf(a.out, "\n提示: 已展示前 %d 条（结果已截断），查看全部请加 --all 或调整 --limit <N>\n", effLimit)
				}
				return nil
			})
		},
	}

	cmd.Flags().StringVar(&nicName, "nic", "", "按网卡名过滤（省略则查看全部已挂载网卡）")
	cmd.Flags().StringVar(&protoStr, "proto", "", "按协议过滤（已知协议名或 IANA 协议号 1-255）")
	cmd.Flags().StringVar(&familyStr, "family", "", "按地址族过滤: v4/v6（省略则先扫 IPv4、未满 limit 再扫 IPv6）")
	cmd.Flags().IntVar(&limit, "limit", config.DefaultCLIListLimit, "最多显示条目数（0 表示不限制）")
	cmd.Flags().BoolVar(&showAll, "all", false, "显示全部连接条目（与 --limit 互斥）")
	return cmd
}

func (a *app) printNicTable(nics []*firewallv1.NicInfo) {
	if len(nics) == 0 {
		fmt.Fprintln(a.out, "（当前无已挂载网卡）")
		return
	}
	tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NIC\tMODE\tDIR_VIEW\tBLACKLIST\tWHITELIST")
	for _, n := range nics {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\n",
			a.ifaces.ResolveName(n.Ifindex),
			formatProtoMode(n.Mode),
			formatDirView(n.SwapDirection),
			n.BlacklistCount,
			n.WhitelistCount,
		)
	}
	_ = tw.Flush()
}

func formatDirView(swapped bool) string {
	if swapped {
		return "swapped"
	}
	return "normal"
}

func resolveListLimit(cmd *cobra.Command, limit int, showAll bool) (int, error) {
	limitChanged := cmd.Flags().Changed("limit")
	if showAll && limitChanged {
		return 0, syntaxErrorf("--all and --limit are mutually exclusive")
	}
	if limit < 0 {
		return 0, syntaxErrorf("--limit must be >= 0")
	}
	if showAll || limit == 0 {
		return 0, nil
	}
	return limit, nil
}

func formatProtoMode(m firewallv1.NicMode) string {
	nm, err := model.NicModeFromProto(m)
	if err != nil {
		return "unknown"
	}
	return nm.String()
}

func formatProtoList(l firewallv1.ListType) string {
	lt, err := model.ListTypeFromProto(l)
	if err != nil {
		return "unknown"
	}
	return lt.String()
}

func formatProtoDir(d firewallv1.Direction) string {
	dir, err := model.DirectionFromProto(d)
	if err != nil {
		return "unknown"
	}
	return dir.String()
}

func formatProtoProtocol(p uint32) string {
	if p == 0 {
		return "-"
	}
	if p > 255 {
		return fmt.Sprintf("%d", p)
	}
	return model.Protocol(p).String()
}

func formatProtoReason(r firewallv1.BlockReason) string {
	switch r {
	case firewallv1.BlockReason_BLOCK_REASON_BLACKLIST:
		return model.ReasonBlacklist.String()
	case firewallv1.BlockReason_BLOCK_REASON_WHITELIST_DROP:
		return model.ReasonWhitelistDrop.String()
	case firewallv1.BlockReason_BLOCK_REASON_FRAGMENT:
		return model.ReasonFragment.String()
	case firewallv1.BlockReason_BLOCK_REASON_MALFORMED:
		return model.ReasonMalformed.String()
	default:
		return "unknown"
	}
}

func formatPortDisplay(p uint32, start, end uint32) string {
	if p == 0 || p > 255 || !model.Protocol(p).HasPorts() {
		return "-"
	}
	if start == 0 && end == 65535 {
		return "any"
	}
	if start == end {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d-%d", start, end)
}

func formatRuleProtocol(anyProtocol bool, p uint32) string {
	if anyProtocol {
		return "any"
	}
	return formatProtoProtocol(p)
}

func formatRuleMatchDisplay(r *firewallv1.Rule) string {
	if r == nil || r.AnyProtocol {
		return "-"
	}
	if r.Protocol > 0 && r.Protocol <= 255 && model.Protocol(r.Protocol).HasICMPTypeCode() {
		if r.IcmpType == nil {
			return "-"
		}
		if r.IcmpCode == nil {
			return fmt.Sprintf("type=%d", *r.IcmpType)
		}
		return fmt.Sprintf("type=%d,code=%d", *r.IcmpType, *r.IcmpCode)
	}
	return formatPortDisplay(r.Protocol, r.DstPortStart, r.DstPortEnd)
}

func formatKernelMatchPrefix(anyProtocol bool, proto, dstPort, masklen uint32) string {
	if anyProtocol {
		return "any/0"
	}
	if proto > 0 && proto <= 255 && model.Protocol(proto).HasICMPTypeCode() {
		icmpType := (dstPort >> 8) & 0xFF
		icmpCode := dstPort & 0xFF
		switch masklen {
		case 0:
			return "any/0"
		case 8:
			return fmt.Sprintf("type=%d/8", icmpType)
		case 16:
			return fmt.Sprintf("type=%d,code=%d/16", icmpType, icmpCode)
		}
	}
	return fmt.Sprintf("%d/%d", dstPort, masklen)
}

func formatProtoIP(family firewallv1.IpFamily, ipv4 uint32, ipv6 []byte) string {
	if family == firewallv1.IpFamily_IP_FAMILY_IPV6 && len(ipv6) == 16 {
		var b [16]byte
		copy(b[:], ipv6)
		return model.FormatIPv6(b)
	}
	return model.FormatIPv4HostU32(ipv4)
}

func formatProtoCIDR(family firewallv1.IpFamily, ipv4 uint32, ipv6 []byte, prefixLen uint32) string {
	return fmt.Sprintf("%s/%d", formatProtoIP(family, ipv4, ipv6), prefixLen)
}

func formatLogEndpoint(family firewallv1.IpFamily, ipv4 uint32, ipv6 []byte, port uint32) string {
	ipStr := formatProtoIP(family, ipv4, ipv6)
	if family == firewallv1.IpFamily_IP_FAMILY_IPV6 {
		return fmt.Sprintf("[%s]:%d", ipStr, port)
	}
	return fmt.Sprintf("%s:%d", ipStr, port)
}

func formatEndpoint(proto uint32, family firewallv1.IpFamily, ipv4 uint32, ipv6 []byte, port uint32) string {
	ipStr := formatProtoIP(family, ipv4, ipv6)
	if proto > 0 && proto <= 255 && model.Protocol(proto).HasPorts() {
		if family == firewallv1.IpFamily_IP_FAMILY_IPV6 {
			return fmt.Sprintf("[%s]:%d", ipStr, port)
		}
		return fmt.Sprintf("%s:%d", ipStr, port)
	}
	return ipStr
}

func formatEmptyConntrackMsg(family firewallv1.IpFamily) string {
	switch family {
	case firewallv1.IpFamily_IP_FAMILY_IPV4:
		return "（内核 conntrack_map 无匹配连接条目）"
	case firewallv1.IpFamily_IP_FAMILY_IPV6:
		return "（内核 conntrack6_map 无匹配连接条目）"
	default:
		return "（内核 conntrack_map / conntrack6_map 无匹配连接条目）"
	}
}

func formatCTState(flags uint32) string {
	if flags == 1 {
		return "closing"
	}
	return "active"
}

func formatDurationMs(ms int64) string {
	if ms < 0 {
		ms = 0
	}
	d := time.Duration(ms) * time.Millisecond
	if d >= time.Second {
		return d.Round(100 * time.Millisecond).String()
	}
	return d.String()
}

func formatTTLMs(ms int64) string {
	if ms <= 0 {
		return "expired"
	}
	return formatDurationMs(ms)
}

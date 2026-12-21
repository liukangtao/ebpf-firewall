package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"ebpf-firewall/internal/bpf"
	"ebpf-firewall/internal/config"
	"ebpf-firewall/internal/engine"
	"ebpf-firewall/internal/server"
	"ebpf-firewall/internal/tc"
	"ebpf-firewall/internal/version"
)

func main() {
	cfg, err := config.LoadDaemonConfig(os.Args[1:], os.Getenv, os.Stderr)
	if err != nil {
		if errors.Is(err, config.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(2)
	}

	if cfg.ShowVersion {
		fmt.Println(version.String("efd"))
		return
	}

	if err := runDaemon(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "efd failed: %v\n", err)
		os.Exit(1)
	}
}

func runDaemon(cfg config.DaemonConfig) error {
	logger, closeLog, err := newDaemonLogger(cfg)
	if err != nil {
		return fmt.Errorf("init logger: %w", err)
	}
	defer func() {
		_ = closeLog()
	}()

	if err := rlimit.RemoveMemlock(); err != nil {
		logger.Error("failed to raise RLIMIT_MEMLOCK", "err", err)
		return fmt.Errorf("remove memlock rlimit: %w", err)
	}

	// 1. 先抢占单实例锁并探测清理失效 .sock，防止双开时误扫运行中实例的 TC Filter。
	uds, err := server.AcquireUDSListener(cfg.SocketPath, cfg.SocketMode, cfg.LockFile)
	if err != nil {
		logger.Error("failed to acquire UDS listener", "socket", cfg.SocketPath, "err", err)
		return err
	}
	defer func() {
		if closeErr := uds.Close(); closeErr != nil {
			logger.Warn("close UDS listener failed", "err", closeErr)
		}
	}()

	// 2. 初始化 Netlink TC 管理器并执行启动全机扫残（仅清理本程序专属标识 Filter）。
	tcMgr, err := tc.NewManager(cfg.TCPriority)
	if err != nil {
		logger.Error("failed to create TC manager", "err", err)
		return err
	}
	defer func() {
		if closeErr := tcMgr.Close(); closeErr != nil {
			logger.Warn("close TC manager failed", "err", closeErr)
		}
	}()

	swept, err := tcMgr.SweepAll()
	if err != nil {
		logger.Error("startup TC residual sweep failed", "err", err)
		return err
	}
	if swept > 0 {
		logger.Warn("cleaned residual TC filters from previous run", "count", swept)
	}

	// 3. 加载共享 eBPF 程序与 7 张 BPF Map（6 张核心数据 Map + 1 张 Perf 事件表）。
	bpfObjs, err := bpf.Load(cfg.ToBPFOptions())
	if err != nil {
		logger.Error("failed to load eBPF objects", "err", err)
		return err
	}
	defer func() {
		if closeErr := bpfObjs.Close(); closeErr != nil {
			logger.Warn("close eBPF objects failed", "err", closeErr)
		}
	}()

	perfSrc, err := engine.NewBPFPerfSource(bpfObjs, 128*1024)
	if err != nil {
		logger.Error("failed to init perf event reader", "err", err)
		return err
	}

	eng := engine.New(
		cfg,
		version.Version,
		engine.NewBPFMapStore(bpfObjs),
		tcMgr,
		perfSrc,
		bpfObjs.IngressProg.FD(),
		bpfObjs.EgressProg.FD(),
		logger,
	)

	rootCtx, cancelRoot := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancelRoot()

	eng.StartBackground(rootCtx)

	grpcSrv := server.NewGRPCServer(eng)
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- grpcSrv.Serve(uds.Listener)
	}()

	logger.Info("efd daemon started",
		slog.String("version", version.Version),
		slog.String("socket", cfg.SocketPath),
		slog.Uint64("tc_priority", uint64(cfg.TCPriority)),
		slog.Duration("ct_gc_interval", cfg.CTGCInterval),
	)

	var serveErr error
	select {
	case <-rootCtx.Done():
		logger.Info("shutdown signal received, stopping daemon...")
	case serveErr = <-serveErrCh:
		if serveErr != nil {
			logger.Error("gRPC server exited unexpectedly", "err", serveErr)
		}
	}

	// 优雅停机：在超时阈值内停止接收与排空活跃请求，然后卸载全部已挂载网卡并释放内核对象。
	stopped := make(chan struct{})
	go func() {
		grpcSrv.GracefulStop()
		close(stopped)
	}()
	timer := time.NewTimer(cfg.ShutdownTimeout)
	select {
	case <-stopped:
		timer.Stop()
	case <-timer.C:
		logger.Warn("graceful gRPC stop timed out, forcing stop", "timeout", cfg.ShutdownTimeout)
		grpcSrv.Stop()
	}

	if err := eng.Close(); err != nil {
		logger.Error("engine shutdown encountered errors", "err", err)
		return errors.Join(serveErr, err)
	}
	logger.Info("efd daemon stopped cleanly")
	return serveErr
}

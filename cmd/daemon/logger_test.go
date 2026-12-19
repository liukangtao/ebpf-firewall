package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ebpf-firewall/internal/config"
)

func TestRotatingFileWriterAndTextLogger(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "daemon.log")

	rw, err := newRotatingFileWriter(logPath, 1, 2, 30)
	if err != nil {
		t.Fatalf("newRotatingFileWriter: %v", err)
	}
	// 为快速验证轮转，将阈值缩为 64 字节。
	rw.maxBytes = 64

	for i := 0; i < 6; i++ {
		if _, err := rw.Write([]byte("line=012345678901234567890123456789\n")); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	if err := rw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var gzCount int
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".gz") {
			gzCount++
		}
	}
	if gzCount == 0 || gzCount > 2 {
		t.Fatalf("expected 1..2 compressed rotated backups (maxBackups=2), got %d", gzCount)
	}

	cfg := config.DefaultDaemonConfig()
	cfg.LogFile = filepath.Join(dir, "slog.log")
	cfg.LogFormat = "text"
	logger, closeFn, err := newDaemonLogger(cfg)
	if err != nil {
		t.Fatalf("newDaemonLogger: %v", err)
	}
	logger.Info("daemon started", "mode", "test")
	if err := closeFn(); err != nil {
		t.Fatalf("closeFn: %v", err)
	}

	raw, err := os.ReadFile(cfg.LogFile)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !strings.Contains(string(raw), "msg=\"daemon started\"") {
		t.Fatalf("expected text slog output, got %q", string(raw))
	}
}

func TestLoggerFormatsLevelsAgePruneAndErrors(t *testing.T) {
	// parseSlogLevel 全分支验证。
	levels := map[string]slog.Level{
		"debug":   slog.LevelDebug,
		"WARN":    slog.LevelWarn,
		"error":   slog.LevelError,
		"info":    slog.LevelInfo,
		"unknown": slog.LevelInfo,
	}
	for in, want := range levels {
		if got := parseSlogLevel(in); got != want {
			t.Fatalf("parseSlogLevel(%q) = %v, want %v", in, got, want)
		}
	}

	// stdout / - 与 JSON 格式。
	for _, target := range []string{"stdout", "-"} {
		cfg := config.DefaultDaemonConfig()
		cfg.LogFile = target
		cfg.LogLevel = "debug"
		cfg.LogFormat = "json"
		logger, closeFn, err := newDaemonLogger(cfg)
		if err != nil || logger == nil {
			t.Fatalf("newDaemonLogger(%s) failed: %v", target, err)
		}
		if err := closeFn(); err != nil {
			t.Fatalf("closeFn(%s) error: %v", target, err)
		}
	}

	dir := t.TempDir()
	// 父路径为普通文件时创建日志目录应失败。
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	badCfg := config.DefaultDaemonConfig()
	badCfg.LogFile = filepath.Join(blocker, "daemon.log")
	if _, _, err := newDaemonLogger(badCfg); err == nil {
		t.Fatal("expected newDaemonLogger error when parent path is a file")
	}

	// 覆盖 Close 幂等、Close 后重开写入、已有文件 size 继承与 maxAge 过期清理。
	logPath := filepath.Join(dir, "age.log")
	staleGz := filepath.Join(dir, "age-20000101T000000.000000000.log.gz")
	if err := os.WriteFile(staleGz, []byte("stale"), 0o644); err != nil {
		t.Fatalf("write stale gz: %v", err)
	}
	oldTime := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(staleGz, oldTime, oldTime); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	rw, err := newRotatingFileWriter(logPath, 1, 5, 1) // maxAge = 1 day
	if err != nil {
		t.Fatalf("newRotatingFileWriter: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatalf("Close 2 (idempotent): %v", err)
	}
	rw.maxBytes = 20
	if _, err := rw.Write([]byte("0123456789012345\n")); err != nil {
		t.Fatalf("Write after close: %v", err)
	}
	if _, err := rw.Write([]byte("trigger-rotation!\n")); err != nil {
		t.Fatalf("Write trigger rotation: %v", err)
	}
	_ = rw.Close()

	if _, err := os.Stat(staleGz); !os.IsNotExist(err) {
		t.Fatalf("expected expired backup %s removed by pruneBackupsLocked, stat err=%v", staleGz, err)
	}

	// compressAndRemove 源文件不存在应报错。
	if err := compressAndRemove(filepath.Join(dir, "missing.log")); err == nil {
		t.Fatal("expected compressAndRemove error for missing file")
	}

	// 压缩失败时未压缩备份仍应纳入 maxBackups 清理范围，避免磁盘无限堆积。
	failDir := t.TempDir()
	failLog := filepath.Join(failDir, "fail.log")
	rwFail, err := newRotatingFileWriter(failLog, 1, 2, 30)
	if err != nil {
		t.Fatalf("newRotatingFileWriter(fail): %v", err)
	}
	rwFail.maxBytes = 20
	rwFail.compressFn = func(string) error {
		return errors.New("injected gzip error")
	}
	for i := 0; i < 6; i++ {
		if _, err := rwFail.Write([]byte("012345678901234567890123456789\n")); err != nil {
			t.Fatalf("Write fail %d: %v", i, err)
		}
	}
	if err := rwFail.Close(); err != nil {
		t.Fatalf("Close fail: %v", err)
	}
	failEntries, err := os.ReadDir(failDir)
	if err != nil {
		t.Fatalf("ReadDir(failDir): %v", err)
	}
	var rawBackups int
	for _, ent := range failEntries {
		if ent.Name() != "fail.log" && strings.HasPrefix(ent.Name(), "fail-") && strings.HasSuffix(ent.Name(), ".log") {
			rawBackups++
		}
	}
	if rawBackups == 0 || rawBackups > 2 {
		t.Fatalf("expected 1..2 uncompressed backups retained (maxBackups=2), got %d", rawBackups)
	}
}

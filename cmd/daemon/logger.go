package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ebpf-firewall/internal/config"
)

type rotatingFileWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	maxAge     time.Duration

	file *os.File
	size int64
	now  func() time.Time

	compressFn func(src string) error
	compressMu sync.Mutex
	bgWG       sync.WaitGroup
}

func newRotatingFileWriter(path string, maxSizeMB, maxBackups, maxAgeDays int) (*rotatingFileWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	w := &rotatingFileWriter{
		path:       path,
		maxBytes:   int64(maxSizeMB) * 1024 * 1024,
		maxBackups: maxBackups,
		maxAge:     time.Duration(maxAgeDays) * 24 * time.Hour,
		now:        time.Now,
		compressFn: compressAndRemove,
	}
	if err := w.openExistingOrNew(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingFileWriter) openExistingOrNew() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", w.path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat log file %s: %w", w.path, err)
	}
	w.file = f
	w.size = info.Size()
	return nil
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		if err := w.openExistingOrNew(); err != nil {
			return 0, err
		}
	}
	if w.maxBytes > 0 && w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}

	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingFileWriter) Close() error {
	w.mu.Lock()
	var err error
	if w.file != nil {
		err = w.file.Close()
		w.file = nil
		w.size = 0
	}
	w.mu.Unlock()

	// 等待异步压缩与清理任务结束，避免退出后残留半截 .gz 文件。
	w.bgWG.Wait()
	return err
}

func (w *rotatingFileWriter) rotateLocked() error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			return err
		}
		w.file = nil
		w.size = 0
	}

	backupRaw := w.backupBasePath()
	renamed := false
	if err := os.Rename(w.path, backupRaw); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("rename log for rotation: %w", err)
	} else if err == nil {
		renamed = true
	}

	if err := w.openExistingOrNew(); err != nil {
		return err
	}

	// 写锁内仅完成文件切换，压缩与清理异步串行执行，避免阻塞控制面日志写入。
	w.bgWG.Add(1)
	go func(src string, shouldCompress bool) {
		defer w.bgWG.Done()
		w.compressMu.Lock()
		defer w.compressMu.Unlock()
		if shouldCompress {
			if err := w.compressFn(src); err != nil {
				fmt.Fprintf(os.Stderr, "log rotation compress failed (%s): %v\n", src, err)
			}
		}
		w.pruneBackups()
	}(backupRaw, renamed)
	return nil
}

func (w *rotatingFileWriter) backupBasePath() string {
	dir := filepath.Dir(w.path)
	base := filepath.Base(w.path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	ts := w.now().UTC().Format("20060102T150405.000000000")
	return filepath.Join(dir, fmt.Sprintf("%s-%s%s", stem, ts, ext))
}

func compressAndRemove(src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	dst := src + ".gz"
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(out)
	if _, err := io.Copy(gz, in); err != nil {
		_ = gz.Close()
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := gz.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Remove(src)
}

func (w *rotatingFileWriter) pruneBackups() {
	dir := filepath.Dir(w.path)
	base := filepath.Base(w.path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	prefix := stem + "-"
	gzSuffix := ext + ".gz"

	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}

	type backupInfo struct {
		path    string
		modTime time.Time
	}
	var backups []backupInfo
	now := w.now()

	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		// 同时纳管已压缩（.gz）与压缩失败后保留的未压缩轮转备份，避免磁盘无限堆积。
		if name == base || !strings.HasPrefix(name, prefix) || (!strings.HasSuffix(name, gzSuffix) && !strings.HasSuffix(name, ext)) {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		full := filepath.Join(dir, name)
		if w.maxAge > 0 && now.Sub(info.ModTime()) > w.maxAge {
			_ = os.Remove(full)
			continue
		}
		backups = append(backups, backupInfo{path: full, modTime: info.ModTime()})
	}

	if w.maxBackups >= 0 && len(backups) > w.maxBackups {
		sort.Slice(backups, func(i, j int) bool {
			return backups[i].modTime.After(backups[j].modTime)
		})
		for _, old := range backups[w.maxBackups:] {
			_ = os.Remove(old.path)
		}
	}
}

func newDaemonLogger(cfg config.DaemonConfig) (*slog.Logger, func() error, error) {
	var out io.Writer
	var closer func() error

	switch strings.TrimSpace(cfg.LogFile) {
	case "stdout", "-":
		out = os.Stdout
		closer = func() error { return nil }
	default:
		rw, err := newRotatingFileWriter(cfg.LogFile, cfg.LogMaxSizeMB, cfg.LogMaxBackups, cfg.LogMaxAgeDays)
		if err != nil {
			return nil, nil, err
		}
		out = rw
		closer = rw.Close
	}

	level := parseSlogLevel(cfg.LogLevel)
	opts := &slog.HandlerOptions{Level: level}

	var handler slog.Handler
	if strings.EqualFold(cfg.LogFormat, "json") {
		handler = slog.NewJSONHandler(out, opts)
	} else {
		handler = slog.NewTextHandler(out, opts)
	}
	return slog.New(handler), closer, nil
}

func parseSlogLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

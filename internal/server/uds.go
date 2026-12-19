package server

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// UDSListener 持有单实例文件锁、Unix Domain Socket 监听句柄与路径生命周期。
type UDSListener struct {
	Listener   net.Listener
	socketPath string
	lockFile   *os.File
	lockPath   string
}

// AcquireUDSListener 获取单实例排他文件锁，探测并清理失效的旧 .sock 文件后启动 UDS 监听与收紧权限。
func AcquireUDSListener(socketPath string, socketMode os.FileMode, lockPath string) (*UDSListener, error) {
	if socketPath == "" || lockPath == "" {
		return nil, errors.New("socket path and lock path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create lock directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), socketParentDirMode(socketMode)); err != nil {
		return nil, fmt.Errorf("create socket directory: %w", err)
	}

	lockFile, err := acquireLockFile(lockPath)
	if err != nil {
		return nil, err
	}

	cleanupLock := func() {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
	}

	if _, statErr := os.Stat(socketPath); statErr == nil {
		// 在持锁状态下探测是否存在活跃监听实例；若无响应则视为上次异常退出残留的失效文件。
		conn, dialErr := net.DialTimeout("unix", socketPath, 300*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			cleanupLock()
			return nil, fmt.Errorf("socket %s is already active", socketPath)
		}
		if rmErr := os.Remove(socketPath); rmErr != nil && !os.IsNotExist(rmErr) {
			cleanupLock()
			return nil, fmt.Errorf("remove stale socket %s: %w", socketPath, rmErr)
		}
	} else if !os.IsNotExist(statErr) {
		cleanupLock()
		return nil, fmt.Errorf("stat socket %s: %w", socketPath, statErr)
	}

	lis, err := listenUnixWithMode(socketPath, socketMode)
	if err != nil {
		cleanupLock()
		return nil, err
	}

	return &UDSListener{
		Listener:   lis,
		socketPath: socketPath,
		lockFile:   lockFile,
		lockPath:   lockPath,
	}, nil
}

const maxUnixSockPathLen = 104

func socketParentDirMode(socketMode os.FileMode) os.FileMode {
	if socketMode&0o077 == 0 {
		return 0o700
	}
	if socketMode&0o007 == 0 {
		return 0o750
	}
	return 0o755
}

func listenUnixWithMode(socketPath string, socketMode os.FileMode) (net.Listener, error) {
	dir := filepath.Dir(socketPath)
	// 路径长度在 sun_path 安全余量内时，先在 0700 临时子目录内完成 bind + chmod，再原子 rename 到目标路径，
	// 避免修改进程全局 umask 且消除 Listen 与 Chmod 之间的权限暴露窗口。
	if stageDir, err := os.MkdirTemp(dir, ".sock-*"); err == nil {
		stageSock := filepath.Join(stageDir, "s")
		if len(stageSock) <= maxUnixSockPathLen {
			lis, err := net.Listen("unix", stageSock)
			if err != nil {
				_ = os.RemoveAll(stageDir)
				return nil, fmt.Errorf("listen unix socket %s: %w", socketPath, err)
			}
			if err := os.Chmod(stageSock, socketMode); err != nil {
				_ = lis.Close()
				_ = os.RemoveAll(stageDir)
				return nil, fmt.Errorf("chmod socket %s to %#o: %w", socketPath, socketMode, err)
			}
			if err := os.Rename(stageSock, socketPath); err != nil {
				_ = lis.Close()
				_ = os.RemoveAll(stageDir)
				return nil, fmt.Errorf("move unix socket into %s: %w", socketPath, err)
			}
			_ = os.Remove(stageDir)
			return lis, nil
		}
		_ = os.RemoveAll(stageDir)
	}

	lis, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix socket %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, socketMode); err != nil {
		_ = lis.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod socket %s to %#o: %w", socketPath, socketMode, err)
	}
	return lis, nil
}

const maxLockRetries = 5

func acquireLockFile(lockPath string) (*os.File, error) {
	for i := 0; i < maxLockRetries; i++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			_ = f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
				return nil, fmt.Errorf("another efd instance is already running (lock %s held)", lockPath)
			}
			return nil, fmt.Errorf("acquire flock on %s: %w", lockPath, err)
		}
		fdInfo, err := f.Stat()
		if err != nil {
			_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
			_ = f.Close()
			return nil, fmt.Errorf("stat locked file %s: %w", lockPath, err)
		}
		pathInfo, err := os.Stat(lockPath)
		if err == nil && os.SameFile(fdInfo, pathInfo) {
			return f, nil
		}
		// 若锁文件在抢锁窗口被外部移除或替换，释放旧 fd 后重试以防双开。
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}
	return nil, fmt.Errorf("failed to acquire stable flock on %s after %d attempts", lockPath, maxLockRetries)
}

// Close 关闭 UDS 监听、清理 .sock 并释放文件锁（不删除 .lock 文件，避免 POSIX flock unlink 双开竞态）。
func (u *UDSListener) Close() error {
	if u == nil {
		return nil
	}
	var errs []error
	if u.Listener != nil {
		if err := u.Listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if u.socketPath != "" {
		if err := os.Remove(u.socketPath); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	if u.lockFile != nil {
		_ = unix.Flock(int(u.lockFile.Fd()), unix.LOCK_UN)
		if err := u.lockFile.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

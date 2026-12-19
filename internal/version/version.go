package version

import "fmt"

// 构建期通过 -ldflags 注入以下版本元信息。
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildTime = "unknown"
)

// String 返回可读的构建版本信息字符串。
func String(binary string) string {
	return fmt.Sprintf("%s version %s (commit=%s, built=%s)", binary, Version, Commit, BuildTime)
}

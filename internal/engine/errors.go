package engine

import "errors"

// 引擎层规范化哨兵错误，供 gRPC 服务端精准映射标准状态码。
var (
	ErrInvalidArgument    = errors.New("invalid argument")
	ErrNicNotAttached     = errors.New("nic not attached")
	ErrNicAlreadyAttached = errors.New("nic already attached")
	ErrResourceExhausted  = errors.New("resource exhausted")
	ErrNotReady           = errors.New("engine not ready")
	ErrWriteLockTimeout   = errors.New("write lock acquisition timed out")
)

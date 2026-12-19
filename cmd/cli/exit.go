package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CLI 设计锁定的精细化退出码规范（0 ~ 5）。
const (
	ExitOK           = 0
	ExitInternal     = 1
	ExitSyntax       = 2
	ExitCommError    = 3
	ExitConflict     = 4
	ExitResourceFull = 5
)

type cliError struct {
	code int
	err  error
}

func (e *cliError) Error() string {
	return e.err.Error()
}

func (e *cliError) Unwrap() error {
	return e.err
}

func syntaxErrorf(format string, args ...any) error {
	return &cliError{code: ExitSyntax, err: fmt.Errorf(format, args...)}
}

func commErrorf(format string, args ...any) error {
	return &cliError{code: ExitCommError, err: fmt.Errorf(format, args...)}
}

func wrapRPCError(err error) error {
	if err == nil {
		return nil
	}
	var ce *cliError
	if errors.As(err, &ce) {
		return ce
	}

	if st, ok := status.FromError(err); ok {
		msg := st.Message()
		switch st.Code() {
		case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
			return &cliError{code: ExitCommError, err: errors.New(msg)}
		case codes.AlreadyExists, codes.NotFound, codes.FailedPrecondition, codes.InvalidArgument:
			return &cliError{code: ExitConflict, err: errors.New(msg)}
		case codes.ResourceExhausted:
			return &cliError{code: ExitResourceFull, err: errors.New(msg)}
		default:
			return &cliError{code: ExitInternal, err: errors.New(msg)}
		}
	}

	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || isLocalSocketConnErr(err) {
		return &cliError{code: ExitCommError, err: err}
	}
	return &cliError{code: ExitInternal, err: err}
}

func isLocalSocketConnErr(err error) bool {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return true
	}
	var netErr *net.OpError
	return errors.As(err, &netErr)
}

func exitCodeOf(err error) int {
	if err == nil {
		return ExitOK
	}
	var ce *cliError
	if errors.As(err, &ce) {
		return ce.code
	}
	// Cobra 自身抛出的参数语法、未知命令或必填 Flag 缺失错误统一映射为退出码 2。
	msg := err.Error()
	if strings.Contains(msg, "unknown command") ||
		strings.Contains(msg, "unknown flag") ||
		strings.Contains(msg, "unknown shorthand flag") ||
		strings.Contains(msg, "required flag") ||
		strings.Contains(msg, "accepts ") ||
		strings.Contains(msg, "flag needs an argument") ||
		strings.Contains(msg, "invalid argument") ||
		strings.Contains(msg, "invalid syntax") {
		return ExitSyntax
	}
	return ExitInternal
}

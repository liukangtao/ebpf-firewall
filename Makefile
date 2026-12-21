BIN_DIR       := bin
ARM64_BIN_DIR := $(BIN_DIR)/linux_arm64

VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X ebpf-firewall/internal/version.Version=$(VERSION) \
	-X ebpf-firewall/internal/version.Commit=$(COMMIT) \
	-X ebpf-firewall/internal/version.BuildTime=$(BUILD_TIME)

.PHONY: all generate build build-arm64 fmt vet check test test-e2e test-scale test-ipv6-throughput clean

all: build

generate:
	@command -v protoc >/dev/null 2>&1 || { echo "missing protoc" >&2; exit 1; }
	@command -v protoc-gen-go >/dev/null 2>&1 || { echo "missing protoc-gen-go" >&2; exit 1; }
	@command -v protoc-gen-go-grpc >/dev/null 2>&1 || { echo "missing protoc-gen-go-grpc" >&2; exit 1; }
	go generate ./internal/pb/...
	@if find ./internal/bpf -maxdepth 1 -name '*.go' 2>/dev/null | grep -q .; then \
		command -v clang >/dev/null 2>&1 || { echo "missing clang" >&2; exit 1; }; \
		command -v llvm-strip >/dev/null 2>&1 || { echo "missing llvm-strip" >&2; exit 1; }; \
		go generate ./internal/bpf/...; \
	fi

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/efd ./cmd/daemon
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/efctl ./cmd/cli

build-arm64:
	@mkdir -p $(ARM64_BIN_DIR)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(ARM64_BIN_DIR)/efd ./cmd/daemon
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(ARM64_BIN_DIR)/efctl ./cmd/cli

fmt:
	@unformatted="$$(gofmt -l cmd internal $$(find test -name '*.go' 2>/dev/null))"; \
	if [ -n "$$unformatted" ]; then \
		echo "unformatted Go files:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

vet:
	go vet ./...

check: fmt vet

test:
	go test -race ./...

test-e2e:
	go test -v -tags=e2e ./test/...

test-scale:
	go test -v -count=1 -tags=scale ./test/...

test-ipv6-throughput:
	go test -v -count=1 -tags=scale -run '^TestPerformanceIPv6ThroughputE2E$$' ./test

clean:
	rm -rf $(BIN_DIR)

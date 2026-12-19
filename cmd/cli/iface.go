package main

import (
	"fmt"
	"net"
	"strings"
)

// IfaceResolver 封装本机网卡名与内核 ifindex 的双向解析，向用户彻底屏蔽 ifindex。
type IfaceResolver interface {
	ResolveIndex(name string) (uint32, error)
	ResolveName(ifindex uint32) string
}

type osIfaceResolver struct{}

func (osIfaceResolver) ResolveIndex(name string) (uint32, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return 0, fmt.Errorf("nic name cannot be empty")
	}
	ifi, err := net.InterfaceByName(trimmed)
	if err != nil {
		return 0, fmt.Errorf("nic %q not found on host: %w", trimmed, err)
	}
	if ifi.Index <= 0 {
		return 0, fmt.Errorf("nic %q returned invalid index %d", trimmed, ifi.Index)
	}
	return uint32(ifi.Index), nil
}

func (osIfaceResolver) ResolveName(ifindex uint32) string {
	if ifindex == 0 {
		return "<unknown>"
	}
	ifi, err := net.InterfaceByIndex(int(ifindex))
	if err != nil || ifi.Name == "" {
		return "<unknown>"
	}
	return ifi.Name
}

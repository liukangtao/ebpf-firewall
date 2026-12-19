package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -cflags "-O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu" -type nic_state_val -type conntrack_key -type conntrack_val -type addr_id_key -type rule_lpm_key -type rule_lpm_val firewallProto bpf/firewall_proto.c

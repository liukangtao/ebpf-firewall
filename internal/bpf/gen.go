package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -cflags "-O2 -g -Wall -Werror -nostdinc -I../../bpf/include" -type nic_state_val -type conntrack_key -type conntrack6_key -type conntrack_val -type addr_id_key -type addr6_id_key -type rule_lpm_key -type rule_lpm_val firewall ../../bpf/firewall.c

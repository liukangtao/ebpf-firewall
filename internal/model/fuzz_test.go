package model

import "testing"

func FuzzParsePortRangeInvariants(f *testing.F) {
	for _, seed := range []string{
		"", "any", "0", "65535", "80", "80-80", "1-65534",
		"1023-1025", "2000-1000", "80-443-", " 53 ",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		start, end, err := ParsePortRange(input)
		if err != nil {
			return
		}
		if start > end {
			t.Fatalf("accepted reversed range %d-%d", start, end)
		}

		prefixes, err := SplitPortRange(start, end)
		if err != nil {
			t.Fatalf("SplitPortRange(%d, %d): %v", start, end, err)
		}
		if len(prefixes) > 30 {
			t.Fatalf("range %d-%d used %d prefixes, want at most 30", start, end, len(prefixes))
		}

		cursor := uint64(start)
		for _, prefix := range prefixes {
			if prefix.MaskLen > 16 {
				t.Fatalf("invalid mask length %d in %+v", prefix.MaskLen, prefix)
			}
			blockSize := uint64(1) << (16 - prefix.MaskLen)
			if uint64(prefix.Port)%blockSize != 0 {
				t.Fatalf("unaligned prefix %+v with block size %d", prefix, blockSize)
			}
			if uint64(prefix.Port) != cursor {
				t.Fatalf("prefix %+v starts coverage at %d, want %d", prefix, prefix.Port, cursor)
			}
			if uint64(prefix.Port)+blockSize > uint64(end)+1 {
				t.Fatalf("prefix %+v exceeds range %d-%d", prefix, start, end)
			}
			if prefix.NetPort != Htons(prefix.Port) {
				t.Fatalf("prefix network port mismatch: %+v", prefix)
			}
			cursor += blockSize
		}
		if cursor != uint64(end)+1 {
			t.Fatalf("prefixes cover through %d, want through %d", cursor, uint64(end)+1)
		}
	})
}

func FuzzParseIPv4CIDRInvariants(f *testing.F) {
	for _, seed := range []string{
		"", "0.0.0.0", "10.0.0.1", "10.0.0.1/24", "0.0.0.0/0",
		"192.168.1.255/32", "2001:db8::1", "2001:db8::/32",
		"192.168.1.1/33", " 172.16.1.1/12 ",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		ip, prefixLen, err := ParseIPv4CIDR(input)
		if err != nil {
			return
		}
		if prefixLen > 32 {
			t.Fatalf("accepted prefix length %d", prefixLen)
		}
		if got, want := ip, MaskIPv4HostU32(ip, prefixLen); got != want {
			t.Fatalf("accepted CIDR with host bits set: ip=%#x canonical=%#x", got, want)
		}

		roundTripIP, roundTripPrefix, err := ParseIPv4CIDR(FormatCIDR(ip, prefixLen))
		if err != nil {
			t.Fatalf("formatted CIDR cannot be parsed: %v", err)
		}
		if roundTripIP != ip || roundTripPrefix != prefixLen {
			t.Fatalf("CIDR round trip = %#x/%d, want %#x/%d",
				roundTripIP, roundTripPrefix, ip, prefixLen)
		}

		prefixes, err := SplitCIDR(ip, prefixLen)
		if err != nil {
			t.Fatalf("SplitCIDR(%#x, %d): %v", ip, prefixLen, err)
		}
		wantCount := 1
		if prefixLen == 0 {
			wantCount = 2
		}
		if len(prefixes) != wantCount {
			t.Fatalf("SplitCIDR returned %d prefixes, want %d", len(prefixes), wantCount)
		}

		rangeStart := uint64(MaskIPv4HostU32(ip, prefixLen))
		rangeSize := uint64(1) << (32 - prefixLen)
		cursor := rangeStart
		for _, prefix := range prefixes {
			if prefix.MaskLen == 0 || prefix.MaskLen > 32 {
				t.Fatalf("invalid split mask length %d", prefix.MaskLen)
			}
			localIP := MaskIPv4HostU32(prefix.HostIP, prefix.MaskLen)
			if prefix.HostIP != localIP {
				t.Fatalf("prefix has host bits set: %+v", prefix)
			}
			if prefix.NetIP != HostU32ToNetU32(prefix.HostIP) {
				t.Fatalf("prefix network representation mismatch: %+v", prefix)
			}

			blockSize := uint64(1) << (32 - prefix.MaskLen)
			if uint64(prefix.HostIP) != cursor {
				t.Fatalf("prefix %+v starts at %d, want %d", prefix, prefix.HostIP, cursor)
			}
			cursor += blockSize
		}
		if cursor != rangeStart+rangeSize {
			t.Fatalf("split coverage ends at %d, want %d", cursor, rangeStart+rangeSize)
		}
	})
}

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

func FuzzParseIPv6CIDRInvariants(f *testing.F) {
	for _, seed := range []string{
		"",
		"::",
		"::/0",
		"::1",
		"::1/128",
		"2001:db8::1/32",
		"2001:db8:1::abcd/64",
		"fe80::1%eth0",
		"::ffff:192.0.2.1",
		"::ffff:192.0.2.1/96",
		"::ffff:192.0.2.1/120",
		"::ffff:192.0.2.1/80",
		"::ffff:0:0/95",
		"2001:db8::/129",
		" 2001:db8::/48 ",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		fam, v4, v6, prefixLen, err := ParseCIDR(input)
		if err != nil {
			return
		}

		if fam == FamilyIPv4 {
			if prefixLen > 32 {
				t.Fatalf("IPv4 result has invalid prefixLen=%d for %q", prefixLen, input)
			}
			if got := MaskIPv4HostU32(v4, prefixLen); got != v4 {
				t.Fatalf("IPv4 result has host bits set: ip=%#x masked=%#x len=%d", v4, got, prefixLen)
			}
			fam2, v42, _, len2, err := ParseCIDR(FormatFamilyCIDR(fam, v4, v6, prefixLen))
			if err != nil || fam2 != FamilyIPv4 || v42 != v4 || len2 != prefixLen {
				t.Fatalf("IPv4 round trip failed: got (%v,%#x,%d,%v), want (%v,%#x,%d)",
					fam2, v42, len2, err, fam, v4, prefixLen)
			}
			return
		}

		if fam != FamilyIPv6 {
			t.Fatalf("unexpected family %v for %q", fam, input)
		}
		if prefixLen > 128 {
			t.Fatalf("IPv6 result has invalid prefixLen=%d for %q", prefixLen, input)
		}
		if got := MaskIPv6(v6, prefixLen); got != v6 {
			t.Fatalf("IPv6 result has host bits set: ip=%x masked=%x len=%d", v6, got, prefixLen)
		}
		if isIPv4MappedPrefix(v6) && prefixLen >= 96 {
			t.Fatalf("mapped IPv6 CIDR >= /96 was not normalized to IPv4: %x/%d", v6, prefixLen)
		}

		fam2, _, v62, len2, err := ParseCIDR(FormatFamilyCIDR(fam, v4, v6, prefixLen))
		if err != nil || fam2 != FamilyIPv6 || v62 != v6 || len2 != prefixLen {
			t.Fatalf("IPv6 round trip failed: got (%v,%x,%d,%v), want (%v,%x,%d)",
				fam2, v62, len2, err, fam, v6, prefixLen)
		}

		prefixes, err := SplitCIDR6(v6, prefixLen)
		if err != nil {
			t.Fatalf("SplitCIDR6(%x, %d): %v", v6, prefixLen, err)
		}
		wantCount := 1
		if prefixLen == 0 {
			wantCount = 2
		}
		if len(prefixes) != wantCount {
			t.Fatalf("SplitCIDR6 returned %d prefixes, want %d", len(prefixes), wantCount)
		}
		for _, p := range prefixes {
			if p.Family != FamilyIPv6 || p.MaskLen == 0 || p.MaskLen > 128 {
				t.Fatalf("invalid IPv6 split prefix: %+v", p)
			}
			if got := MaskIPv6(p.NetIP6, p.MaskLen); got != p.NetIP6 {
				t.Fatalf("IPv6 split prefix has host bits set: %+v", p)
			}
		}
		if prefixLen == 0 {
			var hi [16]byte
			hi[0] = 0x80
			if prefixes[0].MaskLen != 1 || prefixes[0].NetIP6 != ([16]byte{}) ||
				prefixes[1].MaskLen != 1 || prefixes[1].NetIP6 != hi {
				t.Fatalf("unexpected ::/0 split prefixes: %+v", prefixes)
			}
		}
	})
}

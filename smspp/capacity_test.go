package smspp

import (
	"bytes"
	"testing"

	"github.com/gomaja-labs/go-ota/scp80"
)

func TestSizingMatchesWire(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 16)
	aes, err := scp80.NewAES(key, key)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := scp80.NewTripleDES(scp80.LegacyOptIn, key, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		spi      byte
		kic, kid byte
		size     int
		crypto   scp80.Crypter
	}{
		{0, 0, 0, 0, nil},
		{1, 0, 1, 0, nil},
		{1, 0, 5, 0, nil},
		{0x12, 0, 0x12, 4, aes},
		{0x14, 0x12, 0, 0, aes},
		{0x15, 0x12, 1, 0, aes},
		{0x16, 0x12, 0x12, 4, aes},
		{0x16, 0x12, 0x12, 8, aes},
		{0x16, 0x12, 0x12, 16, aes},
		{0x16, 0x15, 0x15, 8, legacy},
	} {
		h := scp80.Header{SPI: scp80.SPI{v.spi, 0}, KIc: v.kic, KID: v.kid, CCLength: v.size}
		for _, wide := range []bool{false, true} {
			for _, n := range []int{0, 1, 2, 63, 97, 98, 99, 111, 113, 118, 121, 122, 230, 242, 250, 251, 260, 400, 1704, 32500} {
				plan, err := CapacityFor(n, h, wide)
				if err != nil {
					t.Fatal(n, h, err)
				}
				for _, k := range []int{n, plan.ScriptBudget, plan.ScriptBudget + 1} {
					b, err := scp80.SealCommand(h, make([]byte, k), v.crypto, scp80.SMSPP)
					if err != nil {
						t.Fatal(k, h, err)
					}
					parts, err := Deliver(b, Options{Originator: "+12025550123", Ref16Bit: wide})
					if err != nil {
						t.Fatal(err)
					}
					count := plan.Segments
					if k > plan.ScriptBudget {
						count++
					}
					if len(parts) != count || k == n && len(b) != plan.PacketBytes {
						t.Fatalf("profile %+v size %d wide %v: got %d octets in %d parts for %+v", h, k, wide, len(b), len(parts), plan)
					}
					if k == n {
						cmd, err := scp80.OpenCommand(b, v.crypto, scp80.SMSPP, v.size)
						if err != nil || int(cmd.PCNTR) != plan.Padding || len(cmd.Data) != n {
							t.Fatal(h, n, plan, cmd.PCNTR, err)
						}
					}
				}
			}
		}
	}
}

func TestUnsealableProfiles(t *testing.T) {
	for _, h := range []scp80.Header{
		{SPI: scp80.SPI{6, 0}, KIc: 0x12, KID: 0x12},
		{SPI: scp80.SPI{2, 0}, KID: 0x12},
		{SPI: scp80.SPI{0x16, 0}, KIc: 0x12, KID: 0x22},
		{SPI: scp80.SPI{0x12, 0}, KIc: 0x12, KID: 0x12},
		{SPI: scp80.SPI{0x12, 0}, KID: 0x12, CCLength: 7},
		{SPI: scp80.SPI{0x12, 0}, KID: 0x12, CNTR: 1 << 40},
		{SPI: scp80.SPI{0x11, 0}, KID: 4},
		{TAR: 0x1000000},
		{CNTR: 42},
	} {
		if _, err := CapacityFor(1, h, false); err == nil {
			t.Errorf("planned %+v", h)
		}
	}
	for _, n := range []int{-1, 65536, 65535, 255*134 - 2 - 16 + 1} {
		if _, err := CapacityPlanner(n, scp80.SPI{}, scp80.AES, false); err == nil {
			t.Errorf("planned %d bytes", n)
		}
	}
	for _, spi := range []scp80.SPI{{}, {0x11, 0}, {0x12, 0}, {0x14, 0}} {
		if _, err := CapacityPlanner(1, spi, scp80.AES, false); err != nil {
			t.Fatal(spi, err)
		}
	}
}

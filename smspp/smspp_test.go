package smspp

import (
	"bytes"
	"slices"
	"testing"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-ota/internal/testkit"
	"github.com/gomaja-labs/go-ota/ram"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja/go-sms/encoding/tpdu"
)

func TestBoundaries(t *testing.T) {
	for _, wide := range []bool{false, true} {
		first, more := 132, 134
		if wide {
			first--
			more--
		}
		for _, n := range []int{1, 137, 138, first + more, first + more + 1, first + 254*more} {
			packet := bytes.Repeat([]byte{0xab}, n)
			opts := Options{Originator: "+12025550123", Reference: 42, Ref16Bit: wide}
			parts, err := Deliver(packet, opts)
			if err != nil {
				t.Fatal(err)
			}
			want := 1
			if n > 137 {
				want = 1 + (n-first+more-1)/more
			}
			if len(parts) != want {
				t.Fatalf("%d: %d != %d", n, len(parts), want)
			}
			for i, p := range parts {
				if p.PID != 0x7f || p.DCS != 0xf6 || !p.UDHI() || p.SmsType() != tpdu.SmsDeliver {
					t.Fatal(p)
				}
				udh, err := p.UDH.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				if want == 1 && !bytes.Equal(udh, []byte{2, 0x70, 0}) {
					t.Fatalf("%x", udh)
				}
				if want > 1 {
					info, ok := p.ConcatInfo()
					if !ok || info.Ref != 42 || info.Ref16Bit != wide || info.Seqno != i+1 || info.Total != want {
						t.Fatal(info)
					}
					_, present := p.UDH.IE(0x70)
					if present != (i == 0) || i == 0 && len(p.UD) != first || i > 0 && i < want-1 && len(p.UD) != more {
						t.Fatal(i, len(p.UD))
					}
				}
				raw, err := p.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				parts[i], err = ParseDeliver(raw)
				if err != nil {
					t.Fatal(err)
				}
			}
			slices.Reverse(parts)
			b, err := ExtractCommand(parts)
			if err != nil || !bytes.Equal(b, packet) {
				t.Fatal(n, err)
			}
			if want > 1 {
				if _, err = ExtractCommand(parts[1:]); err == nil {
					t.Fatal("missing")
				}
				parts[0] = parts[1]
				if _, err = ExtractCommand(parts); err == nil {
					t.Fatal("duplicate")
				}
			}
		}
		if _, err := Deliver(make([]byte, first+254*more+1), Options{Ref16Bit: wide}); err == nil {
			t.Fatal("too many")
		}
	}
}

func TestEnvelopeAndReport(t *testing.T) {
	p, err := Deliver([]byte{1, 2, 3}, Options{Originator: "+12025550123"})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := p[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	sc := []byte{0x91, 0x21, 0xf3}
	a, err := EnvelopeSMSPP(p[0], sc)
	if err != nil || a.CLA != 0x80 || a.INS != 0xc2 || a.P1|a.P2 != 0 || a.Data[0] != 0xd1 {
		t.Fatal(a, err)
	}
	e, err := cat.ParseEnvelope(a.Data)
	if err != nil {
		t.Fatal(err)
	}
	addr, raw, ok := e.SMS()
	if !ok || !bytes.Equal(addr, sc) || !bytes.Equal(wire, raw) {
		t.Fatal("envelope")
	}
	for _, negative := range []bool{true, false} {
		for _, missing := range []bool{true, false} {
			packet := bytes.Repeat([]byte{0x66}, 125)
			report, err := DeliverReport(packet, negative, missing)
			if err != nil {
				t.Fatal(err)
			}
			b, err := report.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			report, err = ParseReport(b, negative)
			if err != nil || report.UDHI() == missing || negative && report.FCS != 0xd5 {
				t.Fatal(report, err)
			}
			got, err := ExtractPoRFromDeliverReport(report)
			if err != nil || !bytes.Equal(got, packet) {
				t.Fatal(got, err)
			}
			report.RPMessage = tpdu.RPError
			report.FCS = 0xd4
			if _, err := ExtractPoRFromDeliverReport(report); err == nil {
				t.Fatal("busy")
			}
		}
	}
	if _, err := DeliverReport(make([]byte, 126), false, false); err == nil {
		t.Fatal("over ack cap")
	}
}

func TestPlanner(t *testing.T) {
	spi := scp80.SPI{0x16, 0x19}
	for _, wide := range []bool{true, false} {
		for n := range 1000 {
			p, err := CapacityPlanner(n, spi, scp80.AES, wide)
			if err != nil {
				t.Fatal(err)
			}
			if p.ScriptBudget < n || p.ScriptBudget%16 != 2 || p.PacketBytes != 10+((n+14+15)/16)*16 {
				t.Fatal(n, p)
			}
			if n <= 98 && (p.Segments != 1 || p.ScriptBudget != 98) {
				t.Fatal(n, p)
			}
			b, err := Deliver(make([]byte, p.PacketBytes), Options{Ref16Bit: wide})
			if err != nil || len(b) != p.Segments {
				t.Fatal(n, p, err)
			}
		}
	}
	for _, n := range []int{16, 24, 32} {
		ks := testkit.Keys(t, 1, n)
		s, err := ram.PutKeySetAdd(cmd.PutKeyRequest{CommandVersion: 1, DEK: keyset.DEK{Version: 1, Key: ks.Keys[2]}, Keys: testkit.Keys(t, 2, n)})
		if err != nil {
			t.Fatal(err)
		}
		b, err := s.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		p, err := CapacityPlanner(len(b), spi, scp80.AES, false)
		if err != nil || p.Segments != map[int]int{16: 1, 24: 2, 32: 2}[n] {
			t.Fatal(n, p, err)
		}
	}
}

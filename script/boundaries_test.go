package script

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
)

func TestCountBoundaries(t *testing.T) {
	for _, v := range []struct {
		count int
		wire  string
	}{
		{1, "ab03800101"}, {127, "ab0380017f"}, {128, "ab0480020080"}, {255, "ab04800200ff"}, {256, "ab0480020100"},
		{32767, "ab0480027fff"}, {32768, "ab058003008000"}, {MaxObjects, "ab05800300ffff"},
	} {
		b, err := (Response{Format: Definite, Executed: v.count}).MarshalBinary()
		if err != nil || !bytes.Equal(b, hexBytes(v.wire)) {
			t.Fatalf("%d: %x %v", v.count, b, err)
		}
		r, err := ParseResponse(Definite, b)
		if err != nil || r.Executed != v.count {
			t.Fatal(r, err)
		}
	}
	for _, s := range []string{"ab03800100", "ab03800180", "ab058003000001", "ab058003010000", "ab0480020081ff", "ab06800101900100"} {
		if _, e := ParseResponse(Definite, hexBytes(s)); e == nil {
			t.Fatal(s)
		}
	}
}

func TestCompactCaseFour(t *testing.T) {
	// 3GPP TS 31.116 V19.0.0 §§5.1–2 and TS 102 226 V19.0.0 §5.1.1.
	for _, tc := range []struct {
		name string
		a    apdu.Command
		wire string
	}{
		{"SIM", apdu.Command{CLA: 0xa0, INS: 0xa4, Data: []byte{0x6f, 0x31}, Le: 15}, "a0a40000026f31a0c000000f"},
		{"USIM", apdu.Command{INS: 0xa4, P2: 4, Data: []byte{0x6f, 0x31}, Le: 256}, "00a40004026f3100c0000000"},
		{"RAM", apdu.Command{CLA: 0x80, INS: 0xf2, P1: 0x40, P2: 2, Data: []byte{0x4f, 0}, Le: 256}, "80f24002024f0000c0000000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(Compact).APDU(tc.a).Build()
			if err != nil || len(s.Commands) != 2 || s.Commands[1].APDU.INS != apdu.INSGetResponse {
				t.Fatal(s, err)
			}
			raw, err := s.MarshalBinary()
			if err != nil || !bytes.Equal(raw, hexBytes(tc.wire)) {
				t.Fatalf("%x %v", raw, err)
			}
		})
	}
	a := apdu.Command{INS: 0xa4, P2: 4, Data: []byte{0x6f, 0x31}, Le: 256}
	if _, err := New(Compact).APDU(a).APDU(read).Build(); !errors.Is(err, ErrScript) {
		t.Fatal(err)
	}
	if _, err := New(Compact).APDU(apdu.Command{INS: 0xb0, Le: 257}).Build(); !errors.Is(err, ErrScript) {
		t.Fatal(err)
	}
}

func TestBadObjectIndex(t *testing.T) {
	wire := hexBytes("aa09220500b0000001fa00")
	prefix, err := ParsePrefix(wire)
	var problem *FormatError
	if !errors.As(err, &problem) || !errors.Is(err, ErrScript) || problem.Code != 1 || problem.Index != 2 || len(prefix.Commands) != 1 || problem.Error() == "" {
		t.Fatal(prefix, err)
	}
	if all, err := Parse(wire); err == nil || len(all.Commands) != 0 {
		t.Fatal("returned partial script to sender")
	}
}

func TestActionCommands(t *testing.T) {
	// ETSI TS 102 223 V19.0.0 annex B, table B.1.
	display := hexBytes("d0158103012100820281028d0404434154c80401020304")
	p, err := cat.ParseProactive(display)
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []byte{ImmediateAction, ErrorAction} {
		s, err := New(Definite).Proactive(tag, p).Build()
		if err != nil || !bytes.Equal(s.Commands[0].Value, display[2:]) {
			t.Fatal(s, err)
		}
	}
	for _, v := range []string{
		"810301210082028102",
		"8103012100820281828d020441",
		"8103012102820281028d020441",
		"8103012100820281028d0204418d020442",
		"810301200082028102",
		"810301200282028103",
	} {
		if _, err := New(Definite).OnError(hexBytes(v)).Build(); err == nil {
			t.Errorf("accepted %s", v)
		}
	}
}

func TestPrematureEOC(t *testing.T) {
	// Two zero octets inside APDU data belong to the value.
	valid := hexBytes("ae80220800d60000030000010000")
	s, err := ParsePrefix(valid)
	if err != nil || len(s.Commands) != 1 || !bytes.Equal(s.Commands[0].APDU.Data, []byte{0, 0, 1}) {
		t.Fatalf("embedded zeros: %+v %v", s, err)
	}
	bad := hexBytes("ae80220800d6000003000001ff0000000000")
	if prefix, err := ParsePrefix(bad); !errors.Is(err, ErrScript) || len(prefix.Commands) != 0 {
		t.Errorf("unknown object before premature EOC yielded %+v, %v", prefix, err)
	}
	for _, tail := range []string{"00", "0000", "ff0000", "220500b00000010000", "ae80220500b00000010000"} {
		b := append(bytes.Clone(valid), hexBytes(tail)...)
		prefix, err := ParsePrefix(b)
		var object *FormatError
		if !errors.Is(err, ErrScript) || errors.As(err, &object) || len(prefix.Commands) != 0 {
			t.Errorf("%x returned executable prefix %+v or object error %v", b, prefix, err)
		}
		if _, err := Parse(b); !errors.Is(err, ErrScript) {
			t.Errorf("Parse(%x): %v", b, err)
		}
	}
}

func TestCompactDualCase(t *testing.T) {
	for _, tc := range []struct {
		name, wire string
		a          apdu.Command
	}{
		{"get data case 2", "80ca00e000", apdu.Command{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256}},
		{"get data case 4", "80cabf30025c0000c0000014", apdu.Command{CLA: 0x80, INS: 0xca, P1: 0xbf, P2: 0x30, Data: []byte{0x5c, 0}, Le: 20}},
		{"get data case 3", "00cabf30025c00", apdu.Command{INS: 0xca, P1: 0xbf, P2: 0x30, Data: []byte{0x5c, 0}}},
		{"status case 2", "80f2000000", apdu.Command{CLA: 0x80, INS: 0xf2, Le: 256}},
		{"status short read", "80f2000110", apdu.Command{CLA: 0x80, INS: 0xf2, P2: 1, Le: 16}},
		{"get status case 4", "80f24002024f0000c0000000", apdu.Command{CLA: 0x80, INS: 0xf2, P1: 0x40, P2: 2, Data: []byte{0x4f, 0}, Le: 256}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := New(Compact).APDU(tc.a).Bytes()
			if err != nil || !bytes.Equal(b, hexBytes(tc.wire)) {
				t.Fatalf("encoded %x %v", b, err)
			}
			s, err := Parse(b)
			if err != nil || len(s.Commands) == 0 {
				t.Fatal(err)
			}
			a := s.Commands[0].APDU
			if a.CLA != tc.a.CLA || a.INS != tc.a.INS || a.P1 != tc.a.P1 || a.P2 != tc.a.P2 || !bytes.Equal(a.Data, tc.a.Data) {
				t.Fatalf("%+v", a)
			}
			if len(tc.a.Data) > 0 && tc.a.Le > 0 {
				if len(s.Commands) != 2 || a.Le != 0 || s.Commands[1].APDU.INS != apdu.INSGetResponse || s.Commands[1].APDU.Le != tc.a.Le {
					t.Fatalf("missing GET RESPONSE: %+v", s)
				}
			} else if len(s.Commands) != 1 || a.Le != tc.a.Le {
				t.Fatalf("unexpected case: %+v", s)
			}
			out, err := s.MarshalBinary()
			if err != nil || !bytes.Equal(out, b) {
				t.Fatalf("round trip: %x %v", out, err)
			}
		})
	}
	for _, b := range []string{"80cabf30025c", "80f24002024f", "00b000000180f2000000"} {
		if _, err := Parse(hexBytes(b)); !errors.Is(err, ErrScript) {
			t.Errorf("accepted %s: %v", b, err)
		}
	}
}

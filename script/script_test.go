package script

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
)

func hexBytes(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}

var selectEF = apdu.Command{INS: 0xa4, P2: 0x0c, Data: []byte{0x6f, 0x31}}
var read = apdu.Command{INS: 0xb0, Le: 1}

func TestFormats(t *testing.T) {
	for _, v := range []struct {
		f         Format
		cmd, resp string
	}{
		{Compact, "00a4000c026f3100b0000001", "029000ab"},
		{Definite, "aa10220700a4000c026f31220500b0000001", "ab088001022303ab9000"},
		{Indefinite, "ae80220700a4000c026f31220500b00000010000", "af80230290002303ab90000000"},
	} {
		s, err := New(v.f).APDU(selectEF).APDU(read).Build()
		if err != nil {
			t.Fatal(err)
		}
		b, err := s.MarshalBinary()
		if err != nil || !bytes.Equal(b, hexBytes(v.cmd)) {
			t.Fatalf("encoded %x %v", b, err)
		}
		parsed, err := Parse(b)
		if err != nil || parsed.Format != v.f || len(parsed.Commands) != 2 {
			t.Fatal(parsed, err)
		}
		r, err := Results(parsed, 2, []apdu.Response{{SW: 0x9000}, {SW: 0x9000, Data: []byte{0xab}}})
		if err != nil {
			t.Fatal(err)
		}
		rb, err := r.MarshalBinary()
		if err != nil || !bytes.Equal(rb, hexBytes(v.resp)) {
			t.Fatalf("response %x %v", rb, err)
		}
		got, err := ParseResponse(v.f, rb)
		if err != nil || len(got.APDUs) != len(r.APDUs) || got.Executed != r.Executed {
			t.Fatal(got, err)
		}
	}
}

func TestActions(t *testing.T) {
	s, err := New(Definite).Chain(FirstPersistent).ProactiveSessionIndication().OnError(nil).APDU(read).EarlyResponse().Refresh(cat.RefreshOptions{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b[2:], hexBytes("8301118101818200220500b000000181018281")) {
		t.Fatalf("%x", b)
	}
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := got.Commands[5].Proactive()
	if err != nil || p.Details.Type != cat.CmdRefresh {
		t.Fatal(p, err)
	}
	if got.ValidateRAM() == nil {
		t.Fatal("persistent RAM chain")
	}
	for _, bad := range []*Builder{
		New(Compact).APDU(read).APDU(selectEF), New(Compact).EarlyResponse(),
		New(Definite).APDU(read).Chain(Last), New(Indefinite).Chain(4),
		New(Definite).APDU(read).ProactiveSessionIndication(), New(Indefinite).EarlyResponse().EarlyResponse(),
		New(Definite).Immediate(nil), New(Definite).OnError([]byte{0x82}), New(Definite).OnError(got.Commands[5].Value),
	} {
		if _, err := bad.Build(); err == nil {
			t.Fatal("accepted invalid sequence")
		}
	}
}

func TestMalformed(t *testing.T) {
	for _, bad := range []string{"", "00", "00b000000100b0000001", "aa00", "aa808101820000", "ae00810182", "ae808101820000ff", "aa03220100", "aa038301ff", "aa03810180", "aa06810181810181", "aa8103810182", "ae80220500b000000000"} {
		if _, err := Parse(hexBytes(bad)); err == nil {
			t.Fatal(bad)
		}
	}
	for _, v := range []struct {
		b    string
		code byte
	}{{"aa021000", 1}, {"aa03220500", 2}, {"aa0122", 3}} {
		_, err := Parse(hexBytes(v.b))
		var e *FormatError
		if !errors.As(err, &e) || e.Code != v.code || e.Index != 1 {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"ab00", "ab038001ff", "ab06800101900104", "ab06800101230100", "ab0480020001", "ab06800101830100", "ab06800101810102"} {
		if _, err := ParseResponse(Definite, hexBytes(bad)); err == nil {
			t.Fatal(bad)
		}
	}
	if !MatchSW(0x63c2, 0x63c0, 0xfff0) || MatchSW(0x6382, 0x63c0, 0xfff0) {
		t.Fatal("mask")
	}
}

func BenchmarkParsePrefix(b *testing.B) {
	builder := New(Definite)
	for range 64 {
		builder.APDU(selectEF).APDU(read)
	}
	wire, err := builder.Bytes()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParsePrefix(wire); err != nil {
			b.Fatal(err)
		}
	}
}

// TS 102 226 §§5.1.1, 5.2.1, 7.1 table 7.1. These fixtures check the
// transport of APDUs independently of the card's supported instructions.
func TestRFMCommandFraming(t *testing.T) {
	for _, raw := range []string{
		// TS 102 221 §§10.1.2, 11.1.7–15.
		"00a2010402aabb00",                           // SEARCH RECORD
		"803200000300000106",                         // INCREASE
		"002000010831323334ffffffff",                 // VERIFY PIN
		"002400011031323334ffffffff35363738ffffffff", // CHANGE PIN
		"002600010831323334ffffffff",                 // DISABLE PIN
		"002800010831323334ffffffff",                 // ENABLE PIN
		"002c000110313233343536373835363738ffffffff", // UNBLOCK PIN
		"00040000026f01",                             // DEACTIVATE FILE
		"00440000026f01",                             // ACTIVATE FILE
		// TS 102 222 §§6.3, 6.4, 6.10, tables 4, 8, 17.
		"00e000001662148202412183026f018a01058b036f060180020010", // CREATE FILE
		"00e40000026f01",                 // DELETE FILE
		"80d400000a620883026f0180020020", // RESIZE FILE
	} {
		wire := hexBytes(raw)
		a, err := apdu.ParseCommand(wire)
		if err != nil {
			t.Fatal(raw, err)
		}
		for _, f := range []Format{Compact, Definite, Indefinite} {
			want := wire
			switch f {
			case Compact:
				if a.Le > 0 {
					want = append(bytes.Clone(wire[:len(wire)-1]), 0, 0xc0, 0, 0, byte(a.Le))
				}
			case Definite:
				want = append([]byte{0xaa, byte(len(wire) + 2), 0x22, byte(len(wire))}, wire...)
			case Indefinite:
				want = append([]byte{0xae, 0x80, 0x22, byte(len(wire))}, wire...)
				want = append(want, 0, 0)
			}
			got, err := New(f).APDU(a).Bytes()
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("format %d, APDU %s: %x, want %x, %v", f, raw, got, want, err)
			}
			s, err := Parse(want)
			if err != nil {
				t.Fatal(raw, err)
			}
			again, err := s.MarshalBinary()
			if err != nil || !bytes.Equal(again, want) {
				t.Fatal(raw, f, err)
			}
		}
	}
}

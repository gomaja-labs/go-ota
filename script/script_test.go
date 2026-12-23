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

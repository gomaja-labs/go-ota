package script

import (
	"bytes"
	"errors"
	"testing"
)

func FuzzScript(f *testing.F) {
	for _, s := range []string{"00b0000000", "80cabf30025c0000c0000014", "80f2000000", "80f24002024f0000c0000000", "aa07220500b0000000", "ae80830101220500b00000000000", "ab088001012303109000", "af80230290000000", "aa0181", "aa058103810101"} {
		f.Add(hexBytes(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if s, e := Parse(b); e == nil {
			p, e := s.MarshalBinary()
			if e != nil || !bytes.Equal(p, b) {
				t.Fatalf("command %x -> %x %v", b, p, e)
			}
		}
		for _, format := range []Format{Compact, Definite, Indefinite} {
			if r, e := ParseResponse(format, b); e == nil {
				p, e := r.MarshalBinary()
				if e != nil || !bytes.Equal(p, b) {
					t.Fatalf("response %x -> %x %v", b, p, e)
				}
			}
		}
	})
}

func FuzzPrematureEOC(f *testing.F) {
	for _, tail := range []string{"", "00", "ff", "220500b0000001", "ae80220500b00000010000"} {
		f.Add(hexBytes(tail))
	}
	valid := hexBytes("ae80220800d60000030000010000")
	f.Fuzz(func(t *testing.T, tail []byte) {
		b := append(bytes.Clone(valid), tail...)
		b = append(b, 0, 0)
		if prefix, err := ParsePrefix(b); !errors.Is(err, ErrScript) || len(prefix.Commands) != 0 {
			t.Fatalf("trailing data after EOC: prefix %+v, error %v", prefix, err)
		}
	})
}

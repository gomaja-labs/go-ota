package tlv

import (
	"bytes"
	"testing"
)

func TestLengths(t *testing.T) {
	for _, v := range []struct {
		n   int
		enc []byte
	}{
		{0, []byte{0}}, {127, []byte{127}}, {128, []byte{0x81, 128}},
		{255, []byte{0x81, 255}}, {256, []byte{0x82, 1, 0}},
		{65535, []byte{0x82, 255, 255}}, {65536, []byte{0x83, 1, 0, 0}},
		{Max, []byte{0x83, 255, 255, 255}},
	} {
		got := AppendLength(nil, v.n)
		if !bytes.Equal(got, v.enc) {
			t.Fatal(v.n, got)
		}
		n, rest, ok := Length(append(got, 0x88))
		if !ok || n != v.n || !bytes.Equal(rest, []byte{0x88}) {
			t.Fatal(n, rest, ok)
		}
		for i := range got {
			if _, _, ok := Length(got[:i]); ok {
				t.Fatalf("short %x", got[:i])
			}
		}
	}
	for _, b := range [][]byte{{0x80}, {0x81, 0}, {0x81, 127}, {0x82, 0, 128}, {0x83, 0, 1, 2}, {0x84, 1, 2, 3, 4}, {255}} {
		if _, _, ok := Length(b); ok {
			t.Fatalf("accepted %x", b)
		}
	}
}

func TestTake(t *testing.T) {
	b := Append(Append(nil, 0x22, []byte{1, 2, 3, 4}), 0x23, nil)
	tag, v, rest, ok := Take(b)
	if !ok || tag != 0x22 || len(v) != 4 || cap(v) != 4 || len(rest) != 2 {
		t.Fatal(tag, v, rest, ok)
	}
	tag, v, rest, ok = Take(rest)
	if !ok || tag != 0x23 || len(v) != 0 || len(rest) != 0 {
		t.Fatal(tag, v, rest, ok)
	}
	for i := range 6 {
		if _, _, _, ok := Take(b[:i]); ok {
			t.Fatal(i)
		}
	}
}

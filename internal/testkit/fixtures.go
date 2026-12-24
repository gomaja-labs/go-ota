// Package testkit supplies deterministic, synthetic card fixtures for tests.
package testkit

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/aid"
)

const (
	Package  aid.AID = "\xf0\x00\x00\x01\x23"
	Module   aid.AID = Package + "\x01"
	Instance aid.AID = Module + "\x02"
)

// CAP constructs a one-applet compact CAP with a directory derived from
// the component sizes (Java Card VM Specification 3.2 chapter 6).
func CAP(t testing.TB) []byte {
	t.Helper()
	component := []struct{ name, hex string }{
		{"Header", "decaffed020206010105f00000012300"},
		{"Directory", ""},
		{"Applet", "0106f000000123010001"},
		{"Import", "01000107a0000000620101"},
		{"ConstantPool", "000101800300"},
		{"Class", "000000800300ff0000000000c0"},
		{"Method", "0001307a"},
		{"StaticField", "00000000000000000000"},
		{"RefLocation", "00000000"},
		{"Export", "01000c0000"},
		{"Descriptor", "0201010002000000000100090001000400010000000000c1000c00000000000001ffff04b431"},
	}
	var size []byte
	for i, c := range component {
		n := len(c.hex) / 2
		if i == 1 {
			n = 33
		}
		size = binary.BigEndian.AppendUint16(size, uint16(n))
	}
	size = append(size, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0)
	component[1].hex = hex.EncodeToString(size)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for i, c := range component {
		v, err := hex.DecodeString(c.hex)
		if err != nil {
			t.Fatal(err)
		}
		w, err := z.Create("example/javacard/" + c.name + ".cap")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(append(binary.BigEndian.AppendUint16([]byte{byte(i + 1)}, uint16(len(v))), v...)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func Keys(t testing.TB, v byte, n int) keyset.KeySet {
	t.Helper()
	ks := keyset.KeySet{Version: keyset.KeyVersionNumber(v)}
	for i := byte(1); i <= 3; i++ {
		k, err := keyset.NewKey(i, keyset.AES, bytes.Repeat([]byte{v*16 + i}, n))
		if err != nil {
			t.Fatal(err)
		}
		ks.Keys = append(ks.Keys, k)
	}
	return ks
}

package scp80

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func fixture(t testing.TB) (Header, *SoftwareCrypter) {
	t.Helper()
	c, err := NewAES(unhex("000102030405060708090a0b0c0d0e0f"), unhex("101112131415161718191a1b1c1d1e1f"))
	if err != nil {
		t.Fatal(err)
	}
	return Header{SPI: SPI{0x16, 0x19}, KIc: 0x12, KID: 0x12, TAR: 0xb00120, CNTR: 0x0102030405}, c
}

// Independently assembled command and response bytes using OpenSSL CMAC
// and zero-IV enc -aes-128-cbc -nopad. Rows 1 and 2 alternate alignment.
func TestSMSVectors(t *testing.T) {
	h, c := fixture(t)
	for _, v := range []struct {
		data, cmd, resp string
		cp, rp          byte
	}{
		{"aabb", "00181516191212b0012096b7a2d6da7f6f14cb6ff5b496dd82d2", "002412b001200aaf6e58f5dde590e006b74aac98eef83ed162a665abd7e089aa9b8caa78e817", 0, 15},
		{"aa", "00181516191212b001200d6264cd64b078442cfa0a75b8a7c947", "001412b00120c5cc1c9f9244c539356add1bed5061c3", 1, 0},
		{"", "00181516191212b0012056df0f25a64eed058a95e66858615f63", "001412b001207066375eec654b9ef7011d39b8785759", 2, 1},
	} {
		d := unhex(v.data)
		raw, err := SealCommand(h, d, c, SMSPP)
		if err != nil || !bytes.Equal(raw, unhex(v.cmd)) {
			t.Fatalf("command %x %v", raw, err)
		}
		cmd, err := OpenCommand(raw, c, SMSPP)
		if err != nil || cmd.PCNTR != v.cp || !cmd.Authenticated || !bytes.Equal(cmd.Data, d) || cmd.CNTR != h.CNTR {
			t.Fatalf("open command %+v %v", cmd, err)
		}
		raw, err = SealResponse(h, OK, d, c, SMSPP)
		if err != nil || !bytes.Equal(raw, unhex(v.resp)) {
			t.Fatalf("response %x %v", raw, err)
		}
		r, err := OpenResponse(raw, h, c, SMSPP)
		if err != nil || r.Status != OK || !r.Authenticated || r.PCNTR != v.rp || !bytes.Equal(r.Data, d) || r.CNTR != h.CNTR || r.TAR != h.TAR {
			t.Fatalf("open response %+v %v", r, err)
		}
	}
}

func TestCRC(t *testing.T) {
	msg := []byte{1, 2, 3, 4, 5}
	if CRC16(msg) != 0x22ec || CRC32(msg) != 0x470b99f4 {
		t.Fatal("TS 102 225 annex B")
	}
}

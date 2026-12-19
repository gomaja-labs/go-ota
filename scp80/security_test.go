package scp80

import (
	"bytes"
	"errors"
	"testing"
)

func TestCMAC(t *testing.T) {
	// NIST AES CMAC examples, SP 800-38B §6.2. Empty, complete and partial blocks.
	msg := unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
	for _, v := range []struct {
		key  string
		tags [4]string
	}{
		{"2b7e151628aed2a6abf7158809cf4f3c", [4]string{"bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c", "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe"}},
		{"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", [4]string{"d17ddf46adaacde531cac483de7a9367", "9e99a7bf31e710900662f65e617c5184", "8a1de5be2eb31aad089a82e6ee908b0e", "a1d5df0eed790f794d77589659f39a11"}},
		{"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", [4]string{"028962f61b7bf89efc6b551f4667d983", "28a7023f452e8f82bd4bf28d8c37c35c", "aaf3d8f1de5640c232f5b169b9c911e6", "e1992190549f6ed5696a2c056c315410"}},
	} {
		c, err := NewAES(nil, unhex(v.key))
		if err != nil {
			t.Fatal(err)
		}
		for i, n := range []int{0, 16, 40, 64} {
			for _, size := range []int{4, 8, 16} {
				got, err := c.CC(msg[:n], size)
				if err != nil || !bytes.Equal(got, unhex(v.tags[i])[:size]) {
					t.Fatalf("CMAC-%d len %d = %x %v", len(v.key)*4, n, got, err)
				}
			}
		}
	}
}

func TestLengthsAndProfiles(t *testing.T) {
	h, c := fixture(t)
	for _, n := range []int{4, 8, 16} {
		h.CCLength = n
		for _, b := range []Binding{SMSPP, Generic} {
			for _, l := range []int{0, 1, 7, 9, 15, 16, 17, 100, 103, 104, 121, 127, 128, 255, 256, 1024, 65480} {
				data := bytes.Repeat([]byte{0x9a}, l)
				wire, err := SealCommand(h, data, c, b)
				if err != nil {
					t.Fatal(err)
				}
				orig := bytes.Clone(wire)
				cmd, err := OpenCommand(wire, c, b, n)
				if err != nil || cmd.CNTR != h.CNTR || !cmd.Authenticated || !bytes.Equal(data, cmd.Data) || !bytes.Equal(wire, orig) {
					t.Fatalf("len=%d %v", l, err)
				}
				if n != 8 {
					if _, err = OpenCommand(wire, c, b); err == nil {
						t.Fatal("unpinned length")
					}
				}
				resp, err := SealResponse(h, 0xc1, data, c, b)
				if err != nil {
					t.Fatal(err)
				}
				r, err := OpenResponse(resp, h, c, b)
				if err != nil || r.Status != 0xc1 || !r.Authenticated || !bytes.Equal(data, r.Data) {
					t.Fatal(l, err)
				}
			}
		}
	}
	raw, err := SealCommand(Header{}, make([]byte, 65521), nil, SMSPP)
	if len(raw) != 65537 || err != nil {
		t.Fatal(len(raw), err)
	}
	if _, err = SealCommand(Header{}, make([]byte, 65522), nil, SMSPP); err == nil {
		t.Fatal("oversized SMS")
	}
	raw, err = SealCommand(Header{}, make([]byte, 65522), nil, Generic)
	if err != nil || !bytes.Equal(raw[:6], unhex("01830100000d")) {
		t.Fatalf("generic %v", err)
	}
	if _, err = OpenCommand(raw, nil, Generic); err != nil {
		t.Fatal(err)
	}
}

func TestUnauthenticated(t *testing.T) {
	h, c := fixture(t)
	raw, err := SealResponse(h, SecurityError, nil, nil, SMSPP)
	if err != nil || !bytes.Equal(raw, unhex("000b0ab0012000000000000006")) {
		t.Fatalf("bare %x %v", raw, err)
	}
	r, err := OpenResponse(raw, h, nil, SMSPP)
	if err != nil || r.Authenticated || r.CNTR != 0 || r.Status != SecurityError || len(r.Data) > 0 {
		t.Fatal(r, err)
	}
	for i := range raw {
		b := bytes.Clone(raw)
		b[i] ^= 1
		if _, err := OpenResponse(b, h, c, SMSPP); err == nil {
			t.Fatal("accepted altered error", i)
		}
	}
	for _, kid := range []byte{0, 1, 5} {
		h := Header{SPI: SPI{0x10, 1}, CNTR: 0xffffffffff, KID: kid}
		if kid != 0 {
			h.SPI = SPI{0x11, 5}
		}
		b, err := SealCommand(h, []byte("check"), nil, SMSPP)
		if err != nil {
			t.Fatal(err)
		}
		cmd, err := OpenCommand(b, nil, SMSPP)
		if err != nil || cmd.CNTR != MaxCounter || cmd.Authenticated {
			t.Fatal(cmd, err)
		}
		resp, err := SealResponse(h, OK, cmd.Data, nil, SMSPP)
		if err != nil {
			t.Fatal(err)
		}
		por, err := OpenResponse(resp, h, nil, SMSPP)
		if err != nil || por.Authenticated || string(por.Data) != "check" {
			t.Fatal(por, err)
		}
		if kid != 0 {
			resp[len(resp)-1] ^= 1
			if _, err := OpenResponse(resp, h, nil, SMSPP); !errors.Is(err, ErrIntegrity) {
				t.Fatal(err)
			}
		}
	}
}

func TestPacketMutation(t *testing.T) {
	h, c := fixture(t)
	for _, binding := range []Binding{SMSPP, Generic} {
		for _, response := range []bool{false, true} {
			raw, err := seal(h, response, OK, []byte("mutable"), c, binding)
			if err != nil {
				t.Fatal(err)
			}
			for i := range raw {
				for bit := range 8 {
					bad := bytes.Clone(raw)
					bad[i] ^= 1 << bit
					if response {
						if _, err := OpenResponse(bad, h, c, binding); err == nil {
							t.Fatalf("response byte %d bit %d", i, bit)
						}
					} else {
						cmd, err := OpenCommand(bad, c, binding)
						if err == nil {
							t.Fatalf("accepted mutation %d bit %d, %+v", i, bit, cmd)
						}
					}
				}
			}
			for i := range raw {
				if _, err := Inspect(raw[:i], response, binding); err == nil {
					t.Fatal("prefix", i)
				}
			}
		}
	}
}

func TestPolicy(t *testing.T) {
	h, c := fixture(t)
	for _, change := range []func(*Header){
		func(h *Header) { h.CNTR = MaxCounter + 1 }, func(h *Header) { h.TAR = 1 << 24 },
		func(h *Header) { h.KID = 0x22 }, func(h *Header) { h.KIc = 0x15 },
		func(h *Header) { h.SPI[0] = 6 }, func(h *Header) { h.SPI[0] = 0x17 },
		func(h *Header) { h.SPI[1] = 0x1b }, func(h *Header) { h.SPI[1] = 0x15 },
		func(h *Header) { h.SPI[0] = 0x12; h.KIc = 0 }, func(h *Header) { h.CCLength = 7 },
		func(h *Header) { h.SPI[1] = 0x80 }, func(h *Header) { h.SPI[0] = 0x96 },
	} {
		x := h
		change(&x)
		if _, err := SealCommand(x, nil, c, SMSPP); err == nil {
			t.Fatalf("accepted %+v", x)
		}
	}
	for _, s := range []Status{0x0d, 0xbf, 0xff} {
		if _, err := SealResponse(h, s, nil, c, SMSPP); err == nil {
			t.Fatal(s)
		}
	}
	if _, err := SealResponse(h, CounterLow, []byte{1}, c, SMSPP); err == nil {
		t.Fatal("error with data")
	}
	b, err := SealResponse(h, CounterLow, nil, c, SMSPP)
	if err != nil {
		t.Fatal(err)
	}
	h.CNTR++
	if _, err = OpenResponse(b, h, c, SMSPP); !errors.Is(err, ErrCorrelation) {
		t.Fatal(err)
	}
	if _, err = NewAES(make([]byte, 15), nil); err == nil {
		t.Fatal("key size")
	}
	if _, err = c.Decrypt(make([]byte, 8)); err == nil {
		t.Fatal("unaligned")
	}
	if _, err = c.CC(nil, 6); err == nil {
		t.Fatal("tag size")
	}
}

func TestLegacy(t *testing.T) {
	if _, err := NewTripleDES(0, make([]byte, 16), nil); err == nil {
		t.Fatal("implicit legacy")
	}
	for _, size := range []int{16, 24} {
		k := unhex("0123456789abcdef23456789abcdef01456789abcdef0123")[:size]
		c, err := NewTripleDES(LegacyOptIn, k, k)
		if err != nil {
			t.Fatal(err)
		}
		id := 0x10 | byte(c.Algorithm())
		h := Header{SPI: SPI{0x16, 0x19}, KIc: id, KID: id, CNTR: 42}
		b, err := SealCommand(h, k, c, SMSPP)
		if err != nil {
			t.Fatal(err)
		}
		cmd, err := OpenCommand(b, c, SMSPP)
		if err != nil || !bytes.Equal(cmd.Data, k) || !cmd.Authenticated {
			t.Fatal(cmd, err)
		}
		if _, err = c.CC(nil, 16); err == nil {
			t.Fatal("long MAC")
		}
	}
}

func FuzzPacket(f *testing.F) {
	h, c := fixture(f)
	for _, b := range []Binding{SMSPP, Generic} {
		for _, status := range []Status{CheckFailed, CipherError, SecurityError, UnknownTAR, InsufficientSecurity} {
			p, err := SealResponse(h, status, nil, nil, b)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(p)
		}
		for _, resp := range []bool{true, false} {
			p, err := seal(h, resp, OK, []byte("packet"), c, b)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(p)
		}
	}
	f.Add([]byte{1, 0x83, 0xff, 0xff, 0xff, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, binding := range []Binding{Generic, SMSPP} {
			cmd, err := OpenCommand(b, c, binding)
			if err == nil && cmd.Authenticated && cmd.SPI.Integrity() != CC {
				t.Fatal("auth")
			}
			r, err := OpenResponse(b, h, c, binding)
			if err == nil && !r.Authenticated {
				switch r.Status {
				case 1, 5, 6, 9, 10:
				default:
					t.Fatal("unexpected bare status")
				}
				if r.CNTR != 0 || r.PCNTR != 0 || len(r.Data) != 0 {
					t.Fatal("nonempty bare response")
				}
			}
		}
	})
}

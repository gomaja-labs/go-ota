package scp80

import (
	"bytes"
	"errors"
	"testing"
)

// TS 102 225 V19.0.0 §4.1 items 3 and 4 and §5.2 table 5. Exercise the
// exception independently of the sender, including all reserved values.
func TestBareErrorStatusSet(t *testing.T) {
	h, key := fixture(t)
	allowed := map[Status]bool{0x01: true, 0x05: true, 0x06: true, 0x09: true, 0x0a: true}
	for _, binding := range []Binding{SMSPP, Generic} {
		packet := func(code Status, tail ...byte) []byte {
			t.Helper()
			p, err := binding.Prefix(true, 10, 10+len(tail))
			if err != nil {
				t.Fatal(err)
			}
			b := append(p, 0xb0, 0x01, 0x20, 0, 0, 0, 0, 0, 0, byte(code))
			return append(b, tail...)
		}
		for n := range 256 {
			code := Status(n)
			raw := packet(code)
			for _, k := range []Crypter{nil, key} {
				r, err := OpenResponse(raw, h, k, binding)
				if !allowed[code] {
					if err == nil {
						t.Fatalf("bare %02x was accepted", code)
					}
					continue
				}
				if err != nil || r.Status != code || r.Authenticated || r.TAR != h.TAR || r.CNTR != 0 || r.PCNTR != 0 || len(r.Data) != 0 {
					t.Fatalf("%02x: %+v %v", code, r, err)
				}
			}
			wire, err := SealResponse(h, code, nil, nil, binding)
			if !allowed[code] {
				if err == nil {
					t.Fatalf("emitted unprotected status %02x", code)
				}
				continue
			}
			if err != nil || !bytes.Equal(wire, raw) {
				t.Fatalf("bare %02x: %x %v", code, wire, err)
			}
			if _, err := SealResponse(h, code, []byte{1}, nil, binding); err == nil {
				t.Fatal("data on error", code)
			}
			if _, err := OpenResponse(packet(code, 0), h, key, binding); err == nil {
				t.Fatal("accepted additional data", code)
			}
			for i := 1; i < len(raw); i++ {
				bad := bytes.Clone(raw)
				bad[len(raw)-1-i] ^= 1
				if _, err := OpenResponse(bad, h, key, binding); err == nil {
					t.Fatalf("accepted malformed %02x, offset from end %d", code, i)
				}
			}
			protected, err := SealResponse(h, code, nil, key, binding)
			if err != nil {
				t.Fatal(err)
			}
			if code == SecurityError {
				if !bytes.Equal(protected, raw) {
					t.Fatalf("06 must be bare: %x", protected)
				}
				continue
			}
			r, err := OpenResponse(protected, h, key, binding)
			if err != nil || !r.Authenticated || r.CNTR != h.CNTR || r.Status != code {
				t.Fatal(r, err)
			}
			if _, err := OpenResponse(protected, h, nil, binding); !errors.Is(err, ErrKey) {
				t.Fatal(code, err)
			}
		}
	}
}

func TestUnusedFields(t *testing.T) {
	for _, v := range []struct {
		spi  byte
		want byte
	}{
		{0, 0}, {2, 2}, {4, 1}, {1, 2},
	} {
		got, err := (Header{SPI: SPI{v.spi, 0}, KIc: 0x12, KID: 0x22}).KVN()
		if err != nil || got != v.want {
			t.Fatalf("SPI %02x got %d,%v want %d", v.spi, got, err, v.want)
		}
	}
	if _, err := (Header{SPI: SPI{0x16, 1}, KIc: 0x12, KID: 0x22}).KVN(); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	h, key := fixture(t)
	h.SPI = SPI{0x12, 9}
	h.KIc = 0
	data := []byte{1, 2}
	raw, err := SealCommand(h, data, key, SMSPP)
	if err != nil {
		t.Fatal(err)
	}
	raw[5] = 0xa1  // different, unused ciphering key version
	raw[15] = 0xff // no ciphering means no padding
	tag, err := key.CC(append(bytes.Clone(raw[:16]), data...), 8)
	if err != nil {
		t.Fatal(err)
	}
	copy(raw[16:], tag)
	got, err := OpenCommand(raw, key, SMSPP)
	if err != nil || !got.Authenticated || got.PCNTR != 0 || !bytes.Equal(got.Data, data) {
		t.Fatal(got, err)
	}
	raw[15] ^= 1
	if _, err = OpenCommand(raw, key, SMSPP); !errors.Is(err, ErrIntegrity) {
		t.Fatal("unused octets must be covered", err)
	}
	resp, err := SealResponse(h, OK, data, key, SMSPP)
	if err != nil {
		t.Fatal(err)
	}
	resp[11] = 1
	tag, err = key.CC(bytes.Join([][]byte{{2, 0x71, 0}, resp[:13], data}, nil), 8)
	if err != nil {
		t.Fatal(err)
	}
	copy(resp[13:], tag)
	r, err := OpenResponse(resp, h, key, SMSPP)
	if err != nil || !r.Authenticated || r.PCNTR != 0 || !bytes.Equal(r.Data, data) {
		t.Fatal(r, err)
	}
	// Unused KID on a cipher-only packet must not select a second set.
	h.SPI, h.KIc, h.KID = SPI{0x14, 0}, 0x12, 0
	raw, err = SealCommand(h, data, key, SMSPP)
	if err != nil {
		t.Fatal(err)
	}
	raw[6] = 0x42
	got, err = OpenCommand(raw, key, SMSPP)
	if err != nil || got.Authenticated || !bytes.Equal(got.Data, data) {
		t.Fatal(got, err)
	}
}

func TestNoPoROptions(t *testing.T) {
	h, key := fixture(t)
	for opts := byte(4); opts < 64; opts += 4 {
		h.SPI[1] = opts
		if _, err := SealCommand(h, nil, key, SMSPP); !errors.Is(err, ErrSPI) {
			t.Errorf("sent unused bits %02x: %v", opts, err)
		}
		if _, _, err := h.CommandSizes(); !errors.Is(err, ErrSPI) {
			t.Errorf("planned unused bits %02x: %v", opts, err)
		}
		raw, err := SealCommand(Header{}, []byte{1, 2}, nil, SMSPP)
		if err != nil {
			t.Fatal(err)
		}
		raw[4] = opts
		got, err := OpenCommand(raw, nil, SMSPP)
		if err != nil || got.SPI != (SPI{}) || !bytes.Equal(got.Data, []byte{1, 2}) {
			t.Errorf("%02x: %+v %v", opts, got, err)
		}
	}
	h.SPI[1] = 0
	if _, err := SealCommand(h, nil, key, SMSPP); err != nil {
		t.Fatal(err)
	}
}

// Retain the provider's return value only to observe its lifetime in tests.
type observingProvider struct {
	Crypter
	plain []byte
	short bool
}

func (p *observingProvider) Decrypt(b []byte) ([]byte, error) {
	plain, err := p.Crypter.Decrypt(b)
	if p.short && err == nil {
		plain = plain[1:]
	}
	p.plain = plain
	return plain, err
}

func TestDecryptScratchLifetime(t *testing.T) {
	h, key := fixture(t)
	input := []byte("independent result")
	for _, response := range []bool{false, true} {
		raw, err := seal(h, response, OK, input, key, SMSPP)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"success", "integrity", "short"} {
			wire := bytes.Clone(raw)
			if kind == "integrity" {
				wire[len(wire)-1] ^= 1
			}
			before := bytes.Clone(wire)
			p := &observingProvider{Crypter: key, short: kind == "short"}
			var got []byte
			if response {
				r, e := OpenResponse(wire, h, p, SMSPP)
				got, err = r.Data, e
			} else {
				cmd, e := OpenCommand(wire, p, SMSPP)
				got, err = cmd.Data, e
			}
			want := map[string]error{"success": nil, "integrity": ErrIntegrity, "short": ErrKey}[kind]
			if !errors.Is(err, want) || err == nil && !bytes.Equal(input, got) || err != nil && got != nil {
				t.Fatal(kind, err)
			}
			if !bytes.Equal(before, wire) || len(p.plain) == 0 || !bytes.Equal(p.plain, make([]byte, len(p.plain))) {
				t.Errorf("uncleared plaintext or modified input, response=%v outcome=%s", response, kind)
			}
		}
	}
}

package scp80

import (
	"bytes"
	"errors"
	"testing"
)

// The sender zeroes reserved bits. The receiver ignores their meaning,
// but the original SPI and unused KIc still enter the CC calculation
// (TS 102 225 V19.0.0 §5.1.0 table 2 and §5.1.1). Independent OpenSSL CMAC.
func TestReservedInput(t *testing.T) {
	_, key := fixture(t)
	raw := unhex("001715f2c91f12b00120010203040500df63b3379bc8d384aa")
	frame, err := Inspect(raw, false, SMSPP)
	if err != nil || frame.SPI != (SPI{0xf2, 0xc9}) {
		t.Fatal(frame, err)
	}
	cmd, err := OpenCommand(raw, key, SMSPP)
	if err != nil || !cmd.Authenticated || cmd.SPI != (SPI{0x12, 9}) || !bytes.Equal(cmd.Data, []byte{0xaa}) {
		t.Fatal(cmd, err)
	}
	raw[3] = 0x12
	if _, err = OpenCommand(raw, key, SMSPP); !errors.Is(err, ErrIntegrity) {
		t.Fatal(err)
	}
}

// The stand-in exposes only the three operations a hardware-backed
// implementation needs to provide. It has no Algorithm method.
type provider struct {
	Crypter
	fail string
	err  error
}

func (p provider) CC(msg []byte, n int) ([]byte, error) {
	if p.fail == "cc" {
		return make([]byte, n-1), p.err
	}
	return p.Crypter.CC(msg, n)
}
func (p provider) Encrypt(msg []byte) ([]byte, error) {
	if p.fail == "enc" {
		return nil, p.err
	}
	return p.Crypter.Encrypt(msg)
}
func (p provider) Decrypt(msg []byte) ([]byte, error) {
	if p.fail == "dec" {
		return nil, p.err
	}
	return p.Crypter.Decrypt(msg)
}

func TestProviderContract(t *testing.T) {
	h, key := fixture(t)
	p := provider{Crypter: key}
	raw, err := SealCommand(h, []byte{1, 2}, p, SMSPP)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenCommand(raw, p, SMSPP)
	if err != nil || !got.Authenticated || !bytes.Equal(got.Data, []byte{1, 2}) {
		t.Fatal(got, err)
	}
	for _, failure := range []error{nil, errors.New("key unavailable")} {
		p.err = failure
		want := failure
		if want == nil {
			want = ErrKey
		}
		for _, operation := range []string{"cc", "enc", "dec"} {
			p.fail = operation
			if p.fail != "dec" {
				if packet, err := SealCommand(h, nil, p, SMSPP); !errors.Is(err, want) || packet != nil {
					t.Fatal(p.fail, err)
				}
			}
			if p.fail != "enc" {
				if r, err := OpenCommand(raw, p, SMSPP); !errors.Is(err, want) || r.Authenticated || r.Data != nil {
					t.Fatal(p.fail, err)
				}
			}
		}
	}
	h.KIc, h.KID = 0x10, 0x10
	if _, err := SealCommand(h, nil, provider{Crypter: key}, SMSPP); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	if _, err := SealCommand(h, nil, key, SMSPP); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyVectors(t *testing.T) {
	// OpenSSL enc -des-ede3-cbc with zero IV, no extra padding.
	for _, row := range []struct {
		n         int
		encrypted string
	}{
		{16, "a6bb373e196b375eb5ef8b9ed40451ff"},
		{24, "f2afd84ee809e2b58f2b7bdab429cc23"},
	} {
		k := unhex("0123456789abcdef23456789abcdef01456789abcdef0123")[:row.n]
		c, err := NewTripleDES(LegacyOptIn, k, k)
		if err != nil {
			t.Fatal(err)
		}
		input := unhex("0123456789abcdefaabb000000000000")
		want := unhex(row.encrypted)
		if out, err := c.Encrypt(input); err != nil || !bytes.Equal(out, want) {
			t.Fatal(out, err)
		}
		for _, n := range []int{8, 10, 16} {
			last := want[8:]
			if n == 8 {
				last = want[:8]
			}
			if mac, err := c.CC(input[:n], 8); err != nil || !bytes.Equal(mac, last) {
				t.Fatal(mac, err)
			}
		}
	}
}

type identifiedProvider struct {
	Crypter
	alg Algorithm
}

func (p identifiedProvider) Algorithm() Algorithm { return p.alg }

func TestAlgorithmCrypter(t *testing.T) {
	h, key := fixture(t)
	var hardware AlgorithmCrypter = identifiedProvider{Crypter: key, alg: AES}
	for _, id := range []byte{0x12, 0x10} {
		h.KIc, h.KID = id, id
		raw, err := SealCommand(h, []byte{1, 2}, hardware, SMSPP)
		if err != nil {
			t.Fatal(err)
		}
		cmd, err := OpenCommand(raw, hardware, SMSPP)
		if err != nil || !cmd.Authenticated || !bytes.Equal(cmd.Data, []byte{1, 2}) {
			t.Fatal(cmd, err)
		}
		unknown := identifiedProvider{Crypter: key}
		if _, err := OpenCommand(raw, unknown, SMSPP); !errors.Is(err, ErrKey) {
			t.Errorf("unknown algorithm: %v", err)
		}
		if id == 0x12 {
			other := identifiedProvider{Crypter: key, alg: TripleDES2}
			if _, err := OpenCommand(raw, other, SMSPP); !errors.Is(err, ErrKey) {
				t.Errorf("mismatched algorithm: %v", err)
			}
		}
	}
}

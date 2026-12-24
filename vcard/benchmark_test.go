package vcard_test

import (
	"bytes"
	"testing"

	"github.com/gomaja-labs/go-ota/ram"
	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/smspp"
	"github.com/gomaja-labs/go-uicc/ef/usim"
)

func BenchmarkPacket(b *testing.B) {
	data := bytes.Repeat([]byte{0xa5}, 112)
	aes := secret(b, profile(b).Keys[0])
	des, err := scp80.NewTripleDES(scp80.LegacyOptIn, data[:24], data[:24])
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  *scp80.SoftwareCrypter
	}{{"AES", aes}, {"3DES", des}} {
		h := header(fileTAR, 1, 1)
		h.KIc = 0x10 | byte(tc.key.Algorithm())
		h.KID = h.KIc
		packet := seal(b, h, data, tc.key)
		b.Run(tc.name+"/Seal", func(b *testing.B) {
			for b.Loop() {
				if _, err := scp80.SealCommand(h, data, tc.key, scp80.SMSPP); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/Open", func(b *testing.B) {
			for b.Loop() {
				if _, err := scp80.OpenCommand(packet, tc.key, scp80.SMSPP); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSMSPP(b *testing.B) {
	data := bytes.Repeat([]byte{0xa5}, 512)
	o := smspp.Options{Originator: address, Reference: 0x1234, Ref16Bit: true}
	parts, err := smspp.Deliver(data, o)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Segment", func(b *testing.B) {
		for b.Loop() {
			if _, err := smspp.Deliver(data, o); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Reassemble", func(b *testing.B) {
		for b.Loop() {
			if _, err := smspp.ExtractCommand(parts); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkScripts(b *testing.B) {
	for _, tc := range []struct {
		name string
		s    script.Script
	}{{"RFM", must(b)(rfm.SafeUpdateEF(hp, usim.HPPLMN(7)))}, {"RAM", must(b)(ram.GetKeyInfo())}} {
		raw := encode(b, tc.s)
		b.Run(tc.name+"/Encode", func(b *testing.B) {
			for b.Loop() {
				if _, err := tc.s.MarshalBinary(); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/Decode", func(b *testing.B) {
			for b.Loop() {
				if _, err := script.Parse(raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCard(b *testing.B) {
	d := profile(b)
	c := virtual(b, d)
	key := secret(b, d.Keys[0])
	s := must(b)(rfm.ReadEF(hp))
	h := header(fileTAR, 0, 1)
	for b.Loop() {
		h.CNTR++
		got := accepted(b, exchange(b, c, h, key, s))
		if len(got.Data) != 1 || got.Data[0] != 6 {
			b.Fatal(got)
		}
	}
}

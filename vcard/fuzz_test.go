package vcard_test

import (
	"bytes"
	"testing"

	"github.com/gomaja-labs/go-ota/ram"
	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/ef/usim"
)

func FuzzDownload(f *testing.F) {
	d := profile(f)
	k := secret(f, d.Keys[0])
	f.Add(encode(f, must(f)(rfm.SafeUpdateEF(hp, usim.HPPLMN(4)))), false)
	f.Add(encode(f, must(f)(ram.GetKeyInfo())), true)
	f.Add([]byte{0x81, 0}, true)
	f.Add([]byte{0xaa, 3, 0x83, 1, 2}, false)
	f.Add([]byte{}, true)
	f.Fuzz(func(t *testing.T, b []byte, management bool) {
		if len(b) > 4096 {
			return
		}
		c := virtual(t, d)
		tar := fileTAR
		if management {
			tar = appTAR
		}
		h := header(tar, 1, 1)
		packet := seal(t, h, b, k)
		changed := bytes.Clone(packet)
		changed[len(changed)-1] ^= 1
		if got := download(t, c, changed); len(got.Report)+len(got.Submit) != 0 {
			t.Fatal("modified packet accepted")
		}
		if n, _ := c.Counter(d.AID, 1); n != 0 {
			t.Fatal(n)
		}
		got := download(t, c, packet)
		p := open(t, got.Report, h, k)
		if !p.Authenticated || p.CNTR != 1 {
			t.Fatal(p)
		}
		if p.Status == scp80.OK && len(p.Data) != 0 {
			format := script.Definite
			if len(b) != 0 && b[0] == 0xae {
				format = script.Indefinite
			} else if len(b) != 0 && b[0]&3 == 0 {
				format = script.Compact
			}
			if _, err := script.ParseResponse(format, p.Data); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.Resume(t.Context()); err != nil {
			t.Fatal(err)
		}
		c.Reset()
		if n, _ := c.Counter(d.AID, 1); n != 1 {
			t.Fatal(n)
		}
		if r := download(t, c, packet); len(r.Report) != 0 && open(t, r.Report, h, k).Status != scp80.CounterLow {
			t.Fatal("reset allowed replay")
		}
	})
}

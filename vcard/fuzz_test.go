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

// TS 102 225 §5.1.4 and TS 102 226 §7. Check the persisted EF and
// counter after a reset, including receipts sent by SMS-SUBMIT.
func FuzzCardUpdate(f *testing.F) {
	f.Add(byte(7), uint16(1), false)
	f.Add(byte(0), uint16(256), true)
	d := profile(f)
	key := secret(f, d.Keys[0])
	f.Fuzz(func(t *testing.T, value byte, start uint16, submit bool) {
		c := virtual(t, d)
		h := header(fileTAR, uint64(start)+1, 1)
		if submit {
			h.SPI[1] |= 0x20
		}
		value %= 81
		accepted(t, exchange(t, c, h, key, must(t)(rfm.UpdateEF(hp, usim.HPPLMN(value)))))
		c.Reset()
		h.CNTR++
		got := accepted(t, exchange(t, c, h, key, must(t)(rfm.ReadEF(hp))))
		if !bytes.Equal(got.Data, []byte{value}) {
			t.Fatalf("read %x after writing %02x", got.Data, value)
		}
		if n, ok := c.Counter(d.AID, 1); !ok || n != h.CNTR {
			t.Fatalf("counter %d, want %d", n, h.CNTR)
		}
	})
}

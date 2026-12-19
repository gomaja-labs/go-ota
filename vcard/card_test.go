package vcard_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-ota/internal/testkit"
	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/smspp"
	"github.com/gomaja-labs/go-ota/vcard"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/ef/usim"
	"github.com/gomaja-labs/go-uicc/fcp"
	"github.com/gomaja-labs/go-uicc/fs"
	"github.com/gomaja-labs/go-uicc/sim"
)

const (
	fileTAR         = aid.TARExpandedADF
	appTAR          = aid.TARExpandedISD
	address         = "+12025550123"
	largeFID fs.FID = 0x6f75
)

var hp = rfm.Transparent(fs.Path{fs.ADF, fs.EFHPPLMN}, 1)

func files(t testing.TB) *sim.Card {
	t.Helper()
	f := sim.New()
	if err := f.AddADF(aid.USIM, nil); err != nil {
		t.Fatal(err)
	}
	for id, data := range map[fs.FID][]byte{fs.EFHPPLMN: {6}, largeFID: bytes.Repeat([]byte{0x46}, 320)} {
		if err := f.AddFile(aid.USIM, fs.Path{id}, sim.File{Structure: fcp.Transparent, Data: data, NoSFI: true}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.AddFile(aid.USIM, fs.Path{0x6f76}, sim.File{Structure: fcp.LinearFixed, Data: []byte{1, 2, 3, 4, 5, 6}, RecordLength: 3, NoSFI: true}); err != nil {
		t.Fatal(err)
	}
	return f
}

func profile(t testing.TB) vcard.Domain {
	t.Helper()
	return vcard.Domain{AID: aid.GPISD, Keys: []keyset.KeySet{testkit.Keys(t, 1, 16)}, RAM: []aid.TAR{appTAR}, RFM: map[aid.TAR]vcard.RFMRoute{fileTAR: {App: aid.USIM, ADF: aid.USIM}}, MO: smspp.Options{MissingUDHI: true}}
}

func virtual(t testing.TB, d vcard.Domain) *vcard.Card {
	t.Helper()
	c, err := vcard.New(files(t), d)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func header(tar aid.TAR, n uint64, v byte) scp80.Header {
	return scp80.Header{SPI: scp80.SPI{0x16, 0x19}, KIc: v<<4 | 2, KID: v<<4 | 2, TAR: tar, CNTR: n}
}

func secret(t testing.TB, k keyset.KeySet) *scp80.SoftwareCrypter {
	t.Helper()
	c, err := scp80.NewAES(k.Keys[0].Bytes(), k.Keys[1].Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func encode(t testing.TB, s script.Script) []byte {
	t.Helper()
	b, err := s.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func seal(t testing.TB, h scp80.Header, b []byte, k scp80.Crypter) []byte {
	t.Helper()
	p, err := scp80.SealCommand(h, b, k, scp80.SMSPP)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func download(t testing.TB, c *vcard.Card, b []byte) vcard.Delivery {
	t.Helper()
	r, err := c.Download(t.Context(), b, address)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func open(t testing.TB, b []byte, h scp80.Header, k scp80.Crypter) scp80.Response {
	t.Helper()
	r, err := scp80.OpenResponse(b, h, k, scp80.SMSPP)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func exchange(t testing.TB, c *vcard.Card, h scp80.Header, k scp80.Crypter, s script.Script) script.Response {
	t.Helper()
	d := download(t, c, seal(t, h, encode(t, s), k))
	b := d.Report
	if len(d.Submit) > 0 {
		var err error
		b, err = smspp.ExtractPoRFromSubmit(d.Submit)
		if err != nil {
			t.Fatal(err)
		}
	}
	p := open(t, b, h, k)
	if p.Status != scp80.OK || !p.Authenticated {
		t.Fatalf("PoR %02x authenticated %t", p.Status, p.Authenticated)
	}
	r, err := script.ParseResponse(s.Format, p.Data)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func last(t testing.TB, r script.Response) apdu.Response {
	t.Helper()
	if r.Failure != nil || len(r.APDUs) == 0 {
		t.Fatalf("script result %+v", r)
	}
	return r.APDUs[len(r.APDUs)-1]
}

func accepted(t testing.TB, r script.Response) apdu.Response {
	t.Helper()
	a := last(t, r)
	for i, x := range r.APDUs {
		if x.SW != apdu.SWSuccess {
			t.Fatalf("response %d unexpectedly returned %04x", i, uint16(x.SW))
		}
	}
	return a
}

// terminal submits the complete command through real D1 ENVELOPE APDUs,
// follows 61xx, and drains 91xx using FETCH and TERMINAL RESPONSE.
func terminal(t testing.TB, c *vcard.Card, b []byte) ([]byte, []cat.Proactive) {
	t.Helper()
	parts, err := smspp.Deliver(b, smspp.Options{Originator: address, Reference: 43})
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(parts)
	link := card.NewSession(c, card.Options{AutoGetResponse: true})
	tx := func(a apdu.Command) apdu.Response {
		t.Helper()
		r, err := link.Transmit(t.Context(), a)
		if err != nil || !r.SW.Success() {
			t.Fatalf("INS %02x: %v, %04x", a.INS, err, uint16(r.SW))
		}
		return r
	}
	var report []byte
	var queue []cat.Proactive
	for i, p := range parts {
		a, err := smspp.EnvelopeSMSPP(p, []byte{0x91, 0x21, 0x43})
		if err != nil {
			t.Fatal(err)
		}
		r := tx(a)
		if len(r.Data) != 0 {
			if i != len(parts)-1 || len(r.Data) > 128 || !bytes.HasPrefix(r.Data, []byte{2, 0x71, 0}) {
				t.Fatalf("acknowledgement %x", r.Data)
			}
			report = r.Data[3:]
		}
		for r.SW.SW1() == 0x91 {
			fetch, err := cat.Fetch(r.SW.Length())
			if err != nil {
				t.Fatal(err)
			}
			cmd, err := cat.ParseProactive(tx(fetch).Data)
			if err != nil {
				t.Fatal(err)
			}
			queue = append(queue, cmd)
			response, err := cat.TerminalResponse(cmd.Details, 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			r = tx(response)
		}
	}
	return report, queue
}

func TestSafeUpdateAndRollback(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(fileTAR, 1, 1)
	patch, err := rfm.SafeUpdateEF(hp, usim.HPPLMN(7))
	if err != nil {
		t.Fatal(err)
	}
	report, actions := terminal(t, c, seal(t, h, encode(t, patch), k))
	if len(actions) != 1 || actions[0].Details.Type != cat.CmdRefresh || actions[0].Details.Qualifier != 1 {
		t.Fatal(actions)
	}
	por := open(t, report, h, k)
	if !por.Authenticated || por.Status != scp80.OK {
		t.Fatal(por)
	}
	evidence, err := rfm.ParseEvidence(hp, por.Data)
	if err != nil || evidence.Before.Value != usim.HPPLMN(6) || evidence.After.Value != usim.HPPLMN(7) {
		t.Fatalf("evidence: %+v %v %x", evidence, err, por.Data)
	}
	// Terminal and management sessions share the installed EF contents.
	selectApp, err := apdu.SelectAID(aid.USIM)
	if err != nil {
		t.Fatal(err)
	}
	selectFile, err := apdu.SelectFile(fs.EFHPPLMN)
	if err != nil {
		t.Fatal(err)
	}
	read, err := apdu.ReadBinary(0, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []apdu.Command{selectApp, selectFile, read} {
		reply, err := c.Transmit(t.Context(), a)
		if err != nil || !reply.SW.Success() || a.INS == apdu.INSReadBinary && !bytes.Equal(reply.Data, []byte{7}) {
			t.Fatal(reply, err)
		}
	}
	undo, err := evidence.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	h.CNTR++
	accepted(t, exchange(t, c, h, k, undo))
	h.CNTR++
	audit, err := rfm.AuditReadBatch(hp)
	if err != nil {
		t.Fatal(err)
	}
	p := open(t, download(t, c, seal(t, h, encode(t, audit.Script), k)).Report, h, k)
	states, err := audit.Parse(p.Data)
	if err != nil || len(states) != 1 || len(states[0].Drift(usim.HPPLMN(6))) != 0 || len(states[0].Drift(usim.HPPLMN(7))) != 1 {
		t.Fatal(states, err)
	}
	if reply, err := c.Transmit(t.Context(), read); err != nil || !bytes.Equal(reply.Data, []byte{6}) {
		t.Fatal(reply, err)
	}
}

func TestReportOverflow(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(fileTAR, 1, 1)
	read, err := rfm.ReadEF(rfm.Transparent(fs.Path{fs.ADF, largeFID}, 320))
	if err != nil {
		t.Fatal(err)
	}
	report, actions := terminal(t, c, seal(t, h, encode(t, read), k))
	p := open(t, report, h, k)
	if !p.Authenticated || p.Status != scp80.ViaSubmit || len(p.Data) != 0 || len(actions) != 3 {
		t.Fatal(p, len(actions))
	}
	var mo []smspp.TPDU
	for _, a := range actions {
		if a.Details.Type != cat.CmdSendSM {
			t.Fatal(a.Details)
		}
		for _, x := range a.Objects {
			if x.Tag == cat.TagSMSPointToPoint {
				part, err := smspp.ParseSubmit(x.Value)
				if err != nil || part.UDHI() || part.DA.Number() != address {
					t.Fatal(err, part.DA)
				}
				mo = append(mo, part)
			}
		}
	}
	raw, err := smspp.ExtractPoRFromSubmit(mo)
	if err != nil {
		t.Fatal(err)
	}
	p = open(t, raw, h, k)
	if !p.Authenticated || p.Status != scp80.OK {
		t.Fatal(p)
	}
	res, err := script.ParseResponse(script.Definite, p.Data)
	if err != nil || len(res.APDUs) != 2 || !bytes.Equal(append(res.APDUs[0].Data, res.APDUs[1].Data...), bytes.Repeat([]byte{0x46}, 320)) {
		t.Fatal(err, res)
	}
}

package vcard_test

import (
	"bytes"
	"testing"

	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/vcard"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/fcp"
	"github.com/gomaja-labs/go-uicc/fs"
	"github.com/gomaja-labs/go-uicc/sim"
)

// An internal HTTP or SMS exchange cannot change the pending FCP or
// selection of the terminal (TS 102 226 V19.0.0 §4 item 4).
func TestTerminalContinuationSurvivesRFM(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	key := secret(t, d.Keys[0])
	tx := func(a apdu.Command) apdu.Response {
		t.Helper()
		r, e := c.Transmit(t.Context(), a)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	app, err := apdu.SelectAID(aid.USIM)
	if err != nil || !tx(app).SW.Success() {
		t.Fatal(err)
	}
	selectFile, err := apdu.SelectFile(largeFID)
	if err != nil {
		t.Fatal(err)
	}
	want := tx(selectFile)
	if f, err := fcp.Parse(want.Data); err != nil || f.FID != largeFID {
		t.Fatal(f, err)
	}
	for i, n := range []int{0, 3} {
		selectFile.Le = n
		first := tx(selectFile)
		if first.SW.SW1() != 0x61 || first.SW.Length() != len(want.Data)-n {
			t.Fatal(first)
		}
		read := must(t)(rfm.ReadEF(hp))
		accepted(t, exchange(t, c, header(fileTAR, uint64(i+1), 1), key, read))
		get, err := apdu.GetResponse(first.SW.Length() - 1)
		if err != nil {
			t.Fatal(err)
		}
		if wrong := tx(get); wrong.SW.SW1() != 0x6c || wrong.SW.Length() != first.SW.Length() {
			t.Fatal(wrong)
		}
		get.Le = first.SW.Length()
		tail := tx(get)
		if tail.SW != apdu.SWSuccess || !bytes.Equal(append(first.Data, tail.Data...), want.Data) {
			t.Fatal(tail)
		}
		a, err := apdu.ReadBinary(0, 1)
		if err != nil || !bytes.Equal(tx(a).Data, []byte{0x46}) {
			t.Fatal(err)
		}
	}
}

func TestExpandedTruncatedFCP(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	sel, err := apdu.SelectFile(fs.EFHPPLMN)
	if err != nil {
		t.Fatal(err)
	}
	sel.Le = 2
	for i, f := range []script.Format{script.Definite, script.Indefinite} {
		s := must(t)(script.New(f).APDU(sel).APDU(apdu.Command{INS: apdu.INSReadBinary, Le: 1}).Build())
		got := exchange(t, c, header(fileTAR, uint64(i+1), 1), secret(t, d.Keys[0]), s)
		if len(got.APDUs) != 1 || len(got.APDUs[0].Data) != 2 || got.APDUs[0].SW != 0x62f1 {
			t.Errorf("%+v", got)
		}
	}
}

// An ADF-only route has no grant to shared directories. Ordinary
// parent selection within the application must still work (§7.3).
func TestApplicationSelectionScope(t *testing.T) {
	f := files(t)
	for id, path := range map[aid.AID]fs.Path{"": {fs.DFTelecom}, aid.USIM: {fs.DF5GS}} {
		if err := f.AddFile(id, path, sim.File{Structure: fcp.DF}); err != nil {
			t.Fatal(err)
		}
	}
	d := profile(t)
	d.RFM[aid.TARExpandedUICC] = vcard.RFMRoute{App: aid.ISIM}
	c, err := vcard.New(f, d)
	if err != nil {
		t.Fatal(err)
	}
	k := secret(t, d.Keys[0])
	parent := apdu.Command{INS: apdu.INSSelect, P1: 3, P2: 12}
	selectID := func(id fs.FID) apdu.Command {
		sel, e := apdu.SelectFile(id)
		if e != nil {
			t.Fatal(e)
		}
		sel.P2, sel.Le = 12, 0
		return sel
	}
	seq := uint64(0)
	run := func(tar aid.TAR, commands ...apdu.Command) script.Response {
		seq++
		b := script.New(script.Definite)
		for _, a := range commands {
			b.APDU(a)
		}
		return exchange(t, c, header(tar, seq, 1), k, must(t)(b.Build()))
	}
	if r := run(fileTAR, parent); last(t, r).SW.Success() {
		t.Errorf("selected a parent above the application")
	}
	if r := run(fileTAR, selectID(fs.DFTelecom)); last(t, r).SW.Success() {
		t.Errorf("selected a shared DF in the ADF session")
	}
	accepted(t, run(aid.TARExpandedUICC, selectID(fs.DFTelecom)))
	accepted(t, run(fileTAR, selectID(fs.DF5GS), parent, selectID(fs.EFHPPLMN)))
}

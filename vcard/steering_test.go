package vcard_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/vcard"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/ef"
	"github.com/gomaja-labs/go-uicc/ef/usim"
	"github.com/gomaja-labs/go-uicc/fcp"
	"github.com/gomaja-labs/go-uicc/fs"
	"github.com/gomaja-labs/go-uicc/sim"
)

func TestSteeringAndAudit(t *testing.T) {
	oplmn := usim.Selector{ID: fs.EFOPLMNwAcT, Size: 40, Entries: []usim.PLMNwAcT{
		{PLMN: usim.PLMN{MCC: "001", MNC: "01"}, AcT: usim.UTRAN},
		{PLMN: usim.PLMN{MCC: "001", MNC: "002"}, AcT: usim.UTRAN},
	}}
	nas := usim.NASConfig{Size: 8}
	nas.SetT3245(true)
	const period = usim.HPPLMN(7)
	blank := usim.PLMNList{ID: fs.EFFPLMN, Size: 15}
	want := []ef.File{oplmn, period, nas, blank}
	for _, fcn := range []bool{false, true} {
		d := profile(t)
		fsys := files(t)
		var targets []rfm.File
		for _, v := range want {
			b, err := v.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			id := v.Format().FID
			targets = append(targets, rfm.Transparent(fs.Path{fs.ADF, id}, len(b)))
			if id != fs.EFHPPLMN {
				if err := fsys.AddFile(aid.USIM, fs.Path{id}, sim.File{Structure: fcp.Transparent, Data: bytes.Repeat([]byte{0x11}, len(b)), NoSFI: true}); err != nil {
					t.Fatal(err)
				}
			}
		}
		c, err := vcard.New(fsys, d)
		if err != nil {
			t.Fatal(err)
		}
		key := secret(t, d.Keys[0])
		h := header(fileTAR, 1, 1)
		s := must(t)(rfm.SteeringOfRoamingUpdate(oplmn, period, nas, true, rfm.SteeringOptions{FPLMNSize: 15, FCN: fcn}))
		ack, actions := terminal(t, c, seal(t, h, encode(t, s), key))
		reply := open(t, ack, h, key)
		if reply.Status != scp80.OK || !reply.Authenticated || len(actions) != 1 {
			t.Fatal(reply, actions)
		}
		r, err := script.ParseResponse(s.Format, reply.Data)
		if err != nil || r.Executed != 9 {
			t.Fatal(r, err)
		}
		accepted(t, r)
		refresh, err := actions[0].RefreshOptions()
		if err != nil {
			t.Fatal(err)
		}
		if fcn {
			if refresh.Mode != cat.FileChangeNotification || len(refresh.Files) != 4 {
				t.Fatal(refresh)
			}
			for i, f := range targets {
				if !slices.Equal(refresh.Files[i], append(fs.Path{fs.MF}, f.Path...)) {
					t.Fatal(refresh.Files)
				}
			}
		} else if refresh.Mode != cat.SteeringOfRoaming || !slices.Equal(refresh.Networks, oplmn.Entries) {
			t.Fatal(refresh)
		}
		h.CNTR++
		audit, err := rfm.AuditReadBatch(targets...)
		if err != nil {
			t.Fatal(err)
		}
		receipt := open(t, download(t, c, seal(t, h, encode(t, audit.Script), key)).Report, h, key)
		results, err := audit.Parse(receipt.Data)
		if err != nil || !receipt.Authenticated || receipt.Status != scp80.OK || len(results) != len(want) {
			t.Fatal(receipt, results, err)
		}
		for i, state := range results {
			b, err := want[i].MarshalBinary()
			if err != nil || len(state.Drift(want[i])) > 0 || !bytes.Equal(b, state.Raw) {
				t.Fatalf("EF %v: got %x want %x (%v)", state.File.Path, state.Raw, b, err)
			}
		}
	}
}

// TS 31.102 V20.1.0 §§4.2.2, 4.2.5, 4.2.12, 4.2.16, 4.2.53.
// Compare with independently specified EF octets, including padding.
func TestSubscriberFiles(t *testing.T) {
	network := usim.PLMN{MCC: "001", MNC: "01"}
	pref := []usim.PLMNwAcT{{PLMN: network, AcT: usim.UTRAN}}
	selector := append([]byte{0x00, 0xf1, 0x10, 0x80, 0}, bytes.Repeat([]byte{0xff}, 35)...)
	fixtures := []struct {
		value ef.File
		wire  []byte
	}{
		{usim.IMSI{Digits: "001010123456789"}, []byte{8, 9, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0x98}},
		{usim.SPN{DisplayCondition: 1, Name: ef.Alpha{Text: "Test"}}, append([]byte{1, 'T', 'e', 's', 't'}, bytes.Repeat([]byte{0xff}, 12)...)},
		{usim.Selector{ID: fs.EFPLMNwAcT, Entries: pref, Size: 40}, selector},
		{usim.Selector{ID: fs.EFOPLMNwAcT, Entries: pref, Size: 40}, selector},
		{usim.PLMNList{ID: fs.EFFPLMN, Entries: []usim.PLMN{network}, Size: 12}, append([]byte{0, 0xf1, 0x10}, bytes.Repeat([]byte{0xff}, 9)...)},
	}
	store := files(t)
	var targets []rfm.File
	for _, tc := range fixtures {
		id := tc.value.Format().FID
		if err := store.AddFile(aid.USIM, fs.Path{id}, sim.File{Structure: fcp.Transparent, Data: make([]byte, len(tc.wire)), NoSFI: true}); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, rfm.Transparent(fs.Path{fs.ADF, id}, len(tc.wire)))
	}
	d := profile(t)
	c, err := vcard.New(store, d)
	if err != nil {
		t.Fatal(err)
	}
	k := secret(t, d.Keys[0])
	h := header(fileTAR, 0, 1)
	for i, tc := range fixtures {
		h.CNTR++
		accepted(t, exchange(t, c, h, k, must(t)(rfm.UpdateEF(targets[i], tc.value))))
	}
	batch, err := rfm.AuditReadBatch(targets...)
	if err != nil {
		t.Fatal(err)
	}
	h.CNTR++
	r := exchange(t, c, h, k, batch.Script)
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	states, err := batch.Parse(raw)
	if err != nil || len(states) != len(fixtures) {
		t.Fatal(len(states), err)
	}
	for i, tc := range fixtures {
		if !bytes.Equal(states[i].Raw, tc.wire) || len(states[i].Drift(tc.value)) != 0 {
			t.Errorf("%x: %x want %x", targets[i].Path, states[i].Raw, tc.wire)
		}
	}
}

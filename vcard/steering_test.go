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

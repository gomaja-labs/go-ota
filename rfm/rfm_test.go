package rfm

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/ef"
	"github.com/gomaja-labs/go-uicc/ef/usim"
	"github.com/gomaja-labs/go-uicc/fcp"
	"github.com/gomaja-labs/go-uicc/fs"
)

func TestSafe(t *testing.T) {
	f := Transparent(fs.Path{fs.ADF, fs.EFHPPLMN}, 1)
	s, err := SafeUpdateEF(f, usim.HPPLMN(7))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Commands) != 6 || !s.Commands[4].IsAction(script.EarlyResponse) {
		t.Fatal(s)
	}
	for i, ins := range []byte{0xa4, 0xb0, 0xd6, 0xb0} {
		if s.Commands[i].APDU.INS != ins {
			t.Fatal(s)
		}
	}
	p, err := s.Commands[5].Proactive()
	if err != nil || p.Details.Qualifier != 1 {
		t.Fatal(p, err)
	}
	r := script.Response{Format: script.Definite, Executed: 5, APDUs: []apdu.Response{{SW: 0x9000, Data: []byte{2}}, {SW: 0x9000, Data: []byte{7}}}}
	raw, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	e, err := ParseEvidence(f, raw)
	if err != nil || e.Before.Value != usim.HPPLMN(2) || e.After.Value != usim.HPPLMN(7) {
		t.Fatal(e, err)
	}
	rollback, err := e.Rollback()
	if err != nil || !bytes.Equal(rollback.Commands[1].APDU.Data, []byte{2}) {
		t.Fatal(rollback, err)
	}
	r.APDUs[1].SW = 0x6982
	raw, err = r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseEvidence(f, raw); err == nil {
		t.Fatal("failed read accepted")
	}
}

func TestUpdateEFRejectsPaddedUSTWithoutService33(t *testing.T) {
	// TS 31.102 V19.6.0 §4.2.8 requires bit 1 of byte 5 even when padding supplies that byte.
	f := Transparent(fs.Path{fs.ADF, fs.EFUST}, 258)
	if _, err := UpdateEF(f, usim.UST{Services: []byte{7}}); !errors.Is(err, ef.ErrInvalid) {
		t.Fatalf("padded UST without service 33 returned %v", err)
	}
}

func TestSizingAndAudit(t *testing.T) {
	f := Transparent(fs.Path{fs.ADF, fs.EFUST}, 258)
	s, err := UpdateEF(f, usim.UST{Services: []byte{7, 0, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Commands) != 3 || len(s.Commands[1].APDU.Data) != 255 || !bytes.Equal(s.Commands[2].APDU.Data, []byte{0, 0, 0}) || s.Commands[2].APDU.P2 != 255 {
		t.Fatal(s)
	}
	if _, err = UpdateEF(f, usim.HPPLMN(3)); err == nil {
		t.Fatal("FID mismatch")
	}
	f.FCP.FileSize = 1
	if _, err = UpdateEF(f, usim.UST{Services: []byte{1, 1}}); err == nil {
		t.Fatal("truncation")
	}
	h := Transparent(fs.Path{fs.ADF, fs.EFHPPLMN}, 1)
	a, err := AuditReadBatch(f, h)
	if err != nil {
		t.Fatal(err)
	}
	r := script.Response{Format: script.Definite, Executed: 4, APDUs: []apdu.Response{{SW: 0x9000, Data: []byte{1}}, {SW: 0x9000, Data: []byte{2}}}}
	b, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	states, err := a.Parse(b)
	if err != nil || len(states) != 2 || len(states[1].Drift(usim.HPPLMN(2))) != 0 || len(states[1].Drift(usim.HPPLMN(3))) == 0 {
		t.Fatal(states, err)
	}
	r.Executed--
	b, err = r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Parse(b); err == nil {
		t.Fatal("short execution")
	}
	f.FCP.FileDescriptor = fcp.FileDescriptor{Structure: fcp.LinearFixed, RecordLength: 5, RecordCount: 2}
	f.FCP.FileSize = 10
	if _, err = ReadEF(f); err == nil {
		t.Fatal("record zero")
	}
	f.Record = 2
	s, err = ReadEF(f)
	if err != nil || s.Commands[1].APDU.INS != 0xb2 || s.Commands[1].APDU.P1 != 2 {
		t.Fatal(s, err)
	}
}

func TestSteering(t *testing.T) {
	o := usim.Selector{ID: fs.EFOPLMNwAcT, Entries: []usim.PLMNwAcT{{PLMN: usim.PLMN{MCC: "001", MNC: "01"}, AcT: usim.UTRAN}}, Size: 40}
	n := usim.NASConfig{Size: 8}
	n.SetT3245(true)
	for _, fcn := range []bool{false, true} {
		s, err := SteeringOfRoamingUpdate(o, usim.HPPLMN(3), n, true, SteeringOptions{FCN: fcn, FPLMNSize: 15})
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Commands) != 10 || !bytes.Equal(s.Commands[7].APDU.Data, bytes.Repeat([]byte{255}, 15)) {
			t.Fatal(s)
		}
		p, err := s.Commands[9].Proactive()
		if err != nil {
			t.Fatal(err)
		}
		opts, err := p.RefreshOptions()
		if err != nil {
			t.Fatal(err)
		}
		if fcn && (opts.Mode != cat.FileChangeNotification || len(opts.Files) != 4) || !fcn && (opts.Mode != cat.SteeringOfRoaming || len(opts.Networks) != 1) {
			t.Fatal(opts)
		}
	}
}

func TestIndefiniteEvidence(t *testing.T) {
	f := Transparent(fs.Path{fs.ADF, fs.EFHPPLMN}, 1)
	good := apdu.Response{SW: apdu.SWSuccess}
	r := script.Response{Format: script.Indefinite, APDUs: []apdu.Response{good, {SW: apdu.SWSuccess, Data: []byte{2}}, good, {SW: apdu.SWSuccess, Data: []byte{3}}}}
	b, err := r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	e, err := ParseEvidence(f, b)
	if err != nil || e.Before.Value != usim.HPPLMN(2) || e.After.Value != usim.HPPLMN(3) {
		t.Fatal(e, err)
	}
	for i := range r.APDUs {
		r.APDUs[i].SW = apdu.SWSecurity
		b, err = r.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = ParseEvidence(f, b); err == nil {
			t.Fatalf("accepted failed APDU %d", i)
		}
		r.APDUs[i].SW = apdu.SWSuccess
	}
	batch, err := AuditReadBatch(f)
	if err != nil {
		t.Fatal(err)
	}
	batch.Script.Format = script.Indefinite
	r.APDUs = r.APDUs[:2]
	b, err = r.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	got, err := batch.Parse(b)
	if err != nil || len(got) != 1 || got[0].Value != usim.HPPLMN(2) {
		t.Fatal(got, err)
	}
}

// A batch can be reused. Editing a returned path must not retarget a
// later decode, or the other half of a read-before/read-after pair.
func TestAuditPathOwnership(t *testing.T) {
	f := Transparent(fs.Path{fs.ADF, fs.EFHPPLMN}, 1)
	a, err := AuditReadBatch(f)
	if err != nil {
		t.Fatal(err)
	}
	wire := []byte{0xab, 8, 0x80, 1, 2, 0x23, 3, 7, 0x90, 0}
	first, err := a.Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	first[0].File.Path[1] = fs.EFSPN
	next, err := a.Parse(wire)
	if err != nil || len(next) != 1 || next[0].File.Path[1] != fs.EFHPPLMN || next[0].Value != usim.HPPLMN(7) {
		t.Errorf("reused batch: %+v, %v", next, err)
	}
	pair := []byte{0xab, 13, 0x80, 1, 5, 0x23, 3, 6, 0x90, 0, 0x23, 3, 7, 0x90, 0}
	evidence, err := ParseEvidence(f, pair)
	if err != nil {
		t.Fatal(err)
	}
	evidence.Before.File.Path[1] = fs.EFSPN
	if evidence.After.File.Path[1] != fs.EFHPPLMN || f.Path[1] != fs.EFHPPLMN {
		t.Error("shared evidence path")
	}
}

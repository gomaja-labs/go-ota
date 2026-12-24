package vcard_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-ota/internal/testkit"
	"github.com/gomaja-labs/go-ota/ram"
	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/vcard"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/ef/usim"
	"github.com/gomaja-labs/go-uicc/fs"
)

func TestReplayPolicies(t *testing.T) {
	for _, policy := range []vcard.ReplayPolicy{vcard.ReportCounter, vcard.BareSecurityError, vcard.Silent} {
		d := profile(t)
		d.Replay = policy
		c := virtual(t, d)
		k := secret(t, d.Keys[0])
		h := header(fileTAR, 8, 1)
		packet := seal(t, h, encode(t, must(t)(rfm.UpdateEF(hp, usim.HPPLMN(11)))), k)
		for i := range packet {
			packet[i] ^= 1
			got := download(t, c, packet)
			if len(got.Report)+len(got.Submit) != 0 {
				t.Fatalf("tamper at %d produced response", i)
			}
			packet[i] ^= 1
		}
		if n, ok := c.Counter(d.AID, 1); !ok || n != 0 {
			t.Fatal(n)
		}
		if p := open(t, download(t, c, packet).Report, h, k); !p.Authenticated || p.Status != scp80.OK {
			t.Fatal(p)
		}
		c.Reset()
		got := download(t, c, packet)
		switch policy {
		case vcard.ReportCounter:
			if p := open(t, got.Report, h, k); !p.Authenticated || p.CNTR != 8 || p.Status != scp80.CounterLow {
				t.Fatal(p)
			}
		case vcard.BareSecurityError:
			if p := open(t, got.Report, h, k); p.Authenticated || p.CNTR != 0 || p.Status != scp80.SecurityError || len(got.Report) != 13 {
				t.Fatal(p)
			}
		case vcard.Silent:
			if len(got.Report)+len(got.Submit) != 0 {
				t.Fatal("unexpected response")
			}
		}
		if n, _ := c.Counter(d.AID, 1); n != 8 {
			t.Fatal(n)
		}
	}
}

func TestCounterScopeAndPoR(t *testing.T) {
	d := profile(t)
	d.Keys = append(d.Keys, testkit.Keys(t, 2, 16))
	d.Counters = map[byte]uint64{2: scp80.MaxCounter - 1}
	second := vcard.Domain{AID: aid.ISDR, Keys: d.Keys, RAM: []aid.TAR{aid.TARISDR}}
	c, err := vcard.New(files(t), d, second)
	if err != nil {
		t.Fatal(err)
	}
	k := secret(t, d.Keys[0])
	probe := encode(t, must(t)(ram.GetKeyInfo()))
	h := header(appTAR, 2, 1)
	h.SPI[0] = 0x1e
	send := func(h scp80.Header, k scp80.Crypter) scp80.Response {
		return open(t, download(t, c, seal(t, h, probe, k)).Report, h, k)
	}
	if p := send(h, k); p.Status != scp80.CounterHigh || !p.Authenticated {
		t.Fatal(p)
	}
	h.CNTR = 1
	if p := send(h, k); p.Status != scp80.OK {
		t.Fatal(p)
	}
	h.TAR = aid.TARISDR
	if p := send(h, k); p.Status != scp80.OK {
		t.Fatal(p)
	}
	h.TAR = fileTAR
	if p := send(h, k); p.Status != scp80.CounterLow {
		t.Fatal(p)
	}
	h.TAR = appTAR
	h.SPI[1] = 0x1a
	h.CNTR++
	if d := download(t, c, seal(t, h, probe, k)); len(d.Report)+len(d.Submit) != 0 {
		t.Fatal("successful error-only PoR")
	}
	if p := send(h, k); p.Status != scp80.CounterLow {
		t.Fatal(p)
	}
	h.SPI[1] = 0
	h.CNTR++
	if d := download(t, c, seal(t, h, probe, k)); len(d.Report)+len(d.Submit) != 0 {
		t.Fatal("unsolicited PoR")
	}
	h.CNTR++
	h.SPI[1] = 0x39
	if d := download(t, c, seal(t, h, probe, k)); len(d.Report) != 0 || len(d.Submit) != 1 {
		t.Fatal("explicit submit")
	}
	h = header(appTAR, scp80.MaxCounter, 2)
	k2 := secret(t, d.Keys[1])
	if p := send(h, k2); p.Status != scp80.OK {
		t.Fatal(p)
	}
	if p := send(h, k2); p.Status != scp80.CounterBlocked {
		t.Fatal(p)
	}
	for _, x := range []struct {
		id aid.AID
		v  byte
		n  uint64
	}{{d.AID, 1, 4}, {d.AID, 2, scp80.MaxCounter}, {second.AID, 1, 1}, {second.AID, 2, 0}} {
		if n, ok := c.Counter(x.id, x.v); !ok || n != x.n {
			t.Fatal(n, x)
		}
	}
}

func TestConcurrentDownload(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(appTAR, 9, 1)
	b := seal(t, h, encode(t, must(t)(ram.GetKeyInfo())), k)
	const workers = 64
	results := make(chan scp80.Status, workers)
	var group sync.WaitGroup
	for range workers {
		group.Go(func() {
			got, err := c.Download(t.Context(), b, address)
			if err != nil {
				t.Error(err)
				return
			}
			p, err := scp80.OpenResponse(got.Report, h, k, scp80.SMSPP)
			if err != nil || !p.Authenticated {
				t.Error(err)
				return
			}
			results <- p.Status
		})
	}
	group.Wait()
	close(results)
	counts := map[scp80.Status]int{}
	for code := range results {
		counts[code]++
	}
	if counts[scp80.OK] != 1 || counts[scp80.CounterLow] != workers-1 {
		t.Fatal(counts)
	}
}

func TestChainAndReset(t *testing.T) {
	for _, first := range []byte{script.First, script.FirstPersistent} {
		d := profile(t)
		c := virtual(t, d)
		k := secret(t, d.Keys[0])
		selectFile, err := apdu.SelectFile(fs.EFHPPLMN)
		if err != nil {
			t.Fatal(err)
		}
		selectFile.P2, selectFile.Le = 12, 0
		read, err := apdu.ReadBinary(0, 1)
		if err != nil {
			t.Fatal(err)
		}
		run := func(n uint64, step byte, a apdu.Command) script.Response {
			return exchange(t, c, header(fileTAR, n, 1), k, must(t)(script.New(script.Definite).Chain(step).APDU(a).Build()))
		}
		accepted(t, run(1, first, selectFile))
		if data := accepted(t, run(2, script.More, read)).Data; !bytes.Equal(data, []byte{6}) {
			t.Fatal(data)
		}
		c.Reset()
		got := run(3, script.Last, read)
		missing := script.Failure{Tag: script.Chaining, Code: 1}
		if first == script.First {
			if got.Failure == nil || *got.Failure != missing {
				t.Fatal(got)
			}
		} else if data := accepted(t, got).Data; !bytes.Equal(data, []byte{6}) {
			t.Fatal(data)
		}
		if r := run(4, script.More, read); r.Failure == nil || *r.Failure != missing {
			t.Fatal(r)
		}
		r := exchange(t, c, header(appTAR, 5, 1), k, must(t)(script.New(script.Indefinite).Chain(script.FirstPersistent).Build()))
		if r.Failure == nil || r.Failure.Tag != script.Chaining || r.Failure.Code != 2 {
			t.Fatal(r)
		}
	}
}

func TestRemoteFileSemantics(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(fileTAR, 0, 1)
	run := func(b *script.Builder) script.Response { h.CNTR++; return exchange(t, c, h, k, must(t)(b.Build())) }
	for _, f := range []script.Format{script.Compact, script.Definite, script.Indefinite} {
		selectFile, err := apdu.SelectFile(largeFID)
		if err != nil {
			t.Fatal(err)
		}
		selectFile.P2, selectFile.Le = 12, 0
		read, err := apdu.ReadBinary(0, 256)
		if err != nil {
			t.Fatal(err)
		}
		res := run(script.New(f).APDU(selectFile).APDU(read))
		if len(accepted(t, res).Data) != 320 {
			t.Fatal(res)
		}
		selectFile.Data = []byte{0x6f, 0x76}
		// TS 102 221 §§11.1.5–6 and TS 102 226 §7.1. An absolute
		// UPDATE RECORD must leave the adjacent record untouched.
		want := []byte{byte(f), 0x80, 0xff}
		update, err := apdu.UpdateRecord(1, want)
		if err != nil {
			t.Fatal(err)
		}
		first, err := apdu.ReadRecord(1, len(want))
		if err != nil {
			t.Fatal(err)
		}
		written := run(script.New(f).APDU(selectFile).APDU(update).APDU(first))
		if data := accepted(t, written).Data; !bytes.Equal(data, want) {
			t.Fatalf("format %d, record 1: %x, want %x", f, data, want)
		}
		record, err := apdu.ReadRecord(2, 256)
		if err != nil {
			t.Fatal(err)
		}
		if data := accepted(t, run(script.New(f).APDU(selectFile).APDU(record))).Data; !bytes.Equal(data, []byte{4, 5, 6}) {
			t.Fatal(data)
		}
	}
	byName, err := apdu.SelectAID(aid.USIM)
	if err != nil {
		t.Fatal(err)
	}
	if got := run(script.New(script.Definite).APDU(byName).APDU(byName)); got.Executed != 1 || last(t, got).SW != apdu.SWBadParameters {
		t.Fatal(got)
	}
	mf, err := apdu.SelectFile(fs.MF)
	if err != nil {
		t.Fatal(err)
	}
	if last(t, run(script.New(script.Definite).APDU(mf))).SW != apdu.SWSecurity {
		t.Fatal("unexpected MF access")
	}
	safe := must(t)(rfm.SafeUpdateEF(hp, usim.HPPLMN(7)))
	h.CNTR++
	accepted(t, exchange(t, c, h, k, safe))
	busy := run(script.New(script.Definite).ProactiveSessionIndication().APDU(byName))
	if busy.Failure == nil || busy.Failure.Tag != script.ImmediateAction || busy.Failure.Code != 1 {
		t.Fatal(busy)
	}
	h.CNTR++
	p := open(t, download(t, c, seal(t, h, []byte{0xaa, 2, 0x88, 0}, k)).Report, h, k)
	res, err := script.ParseResponse(script.Definite, p.Data)
	if err != nil || res.Failure == nil || res.Failure.Tag != script.BadFormat || res.Failure.Code != 1 {
		t.Fatal(err, res)
	}
}

func TestInvalidProvisioning(t *testing.T) {
	d := profile(t)
	for _, x := range []vcard.Domain{{}, {AID: d.AID}, {AID: d.AID, RAM: []aid.TAR{1, 1}}, {AID: d.AID, RAM: d.RAM, MACLengths: map[byte]int{1: 8}}, {AID: d.AID, Keys: []keyset.KeySet{{Version: 1}}, RAM: d.RAM}, {AID: d.AID, Keys: d.Keys, RAM: d.RAM, Counters: map[byte]uint64{1: scp80.MaxCounter + 1}}} {
		if _, err := vcard.New(files(t), x); !errors.Is(err, vcard.ErrConfig) {
			t.Fatal(err)
		}
	}
	if _, err := vcard.New(files(t), d, d); !errors.Is(err, vcard.ErrConfig) {
		t.Fatal(err)
	}
	c := virtual(t, d)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Download(ctx, nil, ""); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, ok := c.Counter(aid.ISDR, 1); ok {
		t.Fatal("unknown SD")
	}
}

func TestBadFormatStopsAtBadObject(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	patch := must(t)(rfm.UpdateEF(hp, usim.HPPLMN(9)))
	read := must(t)(rfm.ReadEF(hp))
	for i, f := range []script.Format{script.Definite, script.Indefinite} {
		patch.Format = f
		raw := encode(t, patch)
		if f == script.Definite {
			raw[1] += 2
			raw = append(raw, 0x77, 0)
		} else {
			raw = append(raw[:len(raw)-2], 0x77, 0, 0, 0)
		}
		h := header(fileTAR, uint64(3*i+1), 1)
		por := open(t, download(t, c, seal(t, h, raw, k)).Report, h, k)
		reply, err := script.ParseResponse(f, por.Data)
		if err != nil || reply.Failure == nil || reply.Failure.Tag != script.BadFormat || reply.Failure.Code != 1 {
			t.Fatal(reply, err)
		}
		if f == script.Definite && (reply.Executed != 3 || len(reply.APDUs) != 0) || f == script.Indefinite && len(reply.APDUs) != 2 {
			t.Fatal(reply)
		}
		h.CNTR++
		if got := accepted(t, exchange(t, c, h, k, read)).Data; !bytes.Equal(got, []byte{9}) {
			t.Fatal("valid prefix was lost", got)
		}
		h.CNTR++
		accepted(t, exchange(t, c, h, k, must(t)(rfm.UpdateEF(hp, usim.HPPLMN(6)))))
	}
}

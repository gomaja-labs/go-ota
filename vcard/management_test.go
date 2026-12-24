package vcard_test

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-ota/internal/testkit"
	"github.com/gomaja-labs/go-ota/ram"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

func must(t testing.TB) func(script.Script, error) script.Script {
	return func(s script.Script, err error) script.Script {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

func TestLoadInstallAndDelete(t *testing.T) {
	for _, limit := range []int{84, 512} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			d := profile(t)
			c := virtual(t, d)
			k := secret(t, d.Keys[0])
			h := header(appTAR, 0, 1)
			scripts, err := ram.LoadAndInstall(testkit.CAP(t), ram.InstallParams{Instance: testkit.Instance, Domain: aid.GPISD}, limit)
			if err != nil {
				t.Fatal(err)
			}
			run := func(s script.Script) script.Response { h.CNTR++; return exchange(t, c, h, k, s) }
			for _, s := range scripts {
				h.CNTR++
				ack, _ := terminal(t, c, seal(t, h, encode(t, s), k))
				p := open(t, ack, h, k)
				r, err := script.ParseResponse(s.Format, p.Data)
				if err != nil || !p.Authenticated || p.Status != scp80.OK || r.Executed != len(s.Commands) {
					t.Fatal(r, p.Status, err)
				}
				for _, a := range r.APDUs {
					if _, err = cmd.ParseConfirmation(a.Data); err != nil || a.SW != 0x9000 {
						t.Fatal(a, err)
					}
				}
			}
			if got := c.Registry(d.AID); len(got) != 3 {
				t.Fatal(got)
			}
			query := func(q cmd.StatusQuery) []registry.Entry {
				t.Helper()
				a := accepted(t, run(must(t)(ram.GetStatus(q))))
				entries, more, err := q.ParseUICC(a)
				if err != nil || more {
					t.Fatal(entries, more, err)
				}
				return entries
			}
			apps := cmd.StatusQuery{Scope: cmd.Applications}
			got := query(apps)
			if len(got) != 1 || got[0].AID != testkit.Instance || got[0].LoadFile != testkit.Package || got[0].State != registry.Selectable {
				t.Fatal(got)
			}
			modules := query(cmd.StatusQuery{Scope: cmd.Modules, Search: testkit.Package.Bytes()})
			if len(modules) != 1 || !slices.Equal(modules[0].Modules, []aid.AID{testkit.Module}) {
				t.Fatal(modules)
			}
			// TS 102 226 §8.2.1.6.0 requires EA on both entries and menu data only on the application.
			mixed := query(cmd.StatusQuery{Scope: cmd.Applications | cmd.LoadFiles})
			if len(mixed) != 2 || mixed[0].AID != testkit.Package || mixed[1].AID != testkit.Instance {
				t.Fatal(mixed)
			}
			if file := mixed[0]; file.HasPrivileges || !file.HasUICC || file.HasMenu {
				t.Errorf("load file registry data = %+v", file)
			}
			if app := mixed[1]; !app.HasPrivileges || !app.HasUICC || !app.HasMenu {
				t.Errorf("application registry data = %+v", app)
			}
			if got := query(cmd.StatusQuery{Scope: cmd.Issuer, Tags: []bertlv.Tag{0x9f70}}); len(got) != 1 || got[0].AID != "" || got[0].State != registry.Secured {
				t.Fatal(got)
			}
			accepted(t, run(must(t)(ram.SetStatus(cmd.Applications, registry.Locked, testkit.Instance))))
			if got := query(apps); got[0].State != registry.Selectable|registry.Locked {
				t.Fatal(got)
			}
			accepted(t, run(must(t)(ram.SetStatus(cmd.Applications, 0, testkit.Instance))))
			if got := query(apps); got[0].State != registry.Selectable {
				t.Fatal(got)
			}
			if sw := last(t, run(must(t)(ram.Delete(testkit.Package, false)))).SW; sw != apdu.SWConditions {
				t.Fatal(sw)
			}
			if limit == 84 {
				accepted(t, run(must(t)(ram.Delete(testkit.Instance, false))))
				accepted(t, run(must(t)(ram.Delete(testkit.Package, false))))
			} else {
				accepted(t, run(must(t)(ram.Delete(testkit.Package, true))))
			}
			if len(c.Registry(d.AID)) != 1 || last(t, run(must(t)(ram.GetStatus(apps)))).SW != apdu.SWNotFound {
				t.Error("deleted application still registered")
			}
		})
	}
}

func TestIssuerStatusIgnoresSearch(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	q := cmd.StatusQuery{
		Scope: cmd.Issuer, Search: []byte{0xff},
		Criteria: []bertlv.TLV{{Tag: 0x9f70, Value: []byte{byte(registry.CardLocked)}}},
		Tags:     []bertlv.Tag{0x9f70},
	}
	a := accepted(t, exchange(t, c, header(appTAR, 1, 1), k, must(t)(ram.GetStatus(q))))
	if !bytes.Equal(a.Data, []byte{0xe3, 4, 0x9f, 0x70, 1, byte(registry.Secured)}) {
		t.Fatalf("issuer projection = %x", a.Data)
	}
	q.Scope |= cmd.Applications
	if sw := last(t, exchange(t, c, header(appTAR, 2, 1), k, must(t)(ram.GetStatus(q)))).SW; sw != apdu.SWNotFound {
		t.Fatalf("combined scope ignored search, got %v", sw)
	}
}

func TestSetStatusTransitions(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(appTAR, 0, 1)
	run := func(s script.Script) script.Response { h.CNTR++; return exchange(t, c, h, k, s) }
	scripts, err := ram.LoadAndInstall(testkit.CAP(t), ram.InstallParams{Instance: testkit.Instance, Domain: d.AID}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range scripts {
		accepted(t, run(s))
	}
	for _, tc := range []struct {
		scope   cmd.Scope
		request registry.State
		sw      apdu.StatusWord
		want    registry.State
	}{
		{cmd.Issuer, registry.Secured, apdu.SWConditions, registry.Secured},
		{cmd.Issuer, registry.CardLocked, apdu.SWSuccess, registry.CardLocked},
		{cmd.Issuer, registry.CardLocked, apdu.SWConditions, registry.CardLocked},
		{cmd.Issuer, registry.Secured, apdu.SWSuccess, registry.Secured},
		{cmd.Applications, 0, apdu.SWConditions, registry.Selectable},
		{cmd.Applications, 0x17, apdu.SWConditions, registry.Selectable},
		{cmd.Applications, 0x97, apdu.SWSuccess, registry.Locked | registry.Selectable},
		{cmd.Applications, registry.Locked, apdu.SWConditions, registry.Locked | registry.Selectable},
		{cmd.Applications, registry.Installed, apdu.SWSuccess, registry.Selectable},
	} {
		var id aid.AID
		if tc.scope == cmd.Applications {
			id = testkit.Instance
		}
		sw := last(t, run(must(t)(ram.SetStatus(tc.scope, tc.request, id)))).SW
		q := cmd.StatusQuery{Scope: tc.scope}
		entries, more, err := q.ParseUICC(accepted(t, run(must(t)(ram.GetStatus(q)))))
		if sw != tc.sw || err != nil || more || len(entries) != 1 || entries[0].State != tc.want {
			t.Errorf("SET STATUS %02x %02x returned %v, entries %+v, more %t, err %v, want %v state %02x", tc.scope, tc.request, sw, entries, more, err, tc.sw, tc.want)
		}
	}
}

func TestLoadFailuresDoNotPublish(t *testing.T) {
	for _, change := range []string{"order", "digest", "last", "domain", "module"} {
		t.Run(change, func(t *testing.T) {
			d := profile(t)
			c := virtual(t, d)
			k := secret(t, d.Keys[0])
			ss, err := ram.LoadAndInstall(testkit.CAP(t), ram.InstallParams{Instance: testkit.Instance, Domain: d.AID}, 1024)
			if err != nil {
				t.Fatal(err)
			}
			commands := ss[0].Commands
			switch change {
			case "order":
				commands[1].APDU.P2 = 1
			case "digest":
				commands[1].APDU.Data[10] ^= 1
			case "last":
				commands[len(commands)-2].APDU.P1 = 0
			case "domain":
				commands[0].APDU.Data[7] ^= 1
			case "module":
				commands[len(commands)-1].APDU.Data[7] ^= 1
			}
			res := exchange(t, c, header(appTAR, 1, 1), k, ss[0])
			expected := 1
			if change == "module" {
				expected = 2
			}
			if last(t, res).SW.Success() || len(c.Registry(d.AID)) != expected {
				t.Fatal(res, c.Registry(d.AID))
			}
		})
	}
}

func TestStoreData(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	values := []cmd.DGI{{ID: 0x1001, Data: bytes.Repeat([]byte{0x5a}, 312)}, {ID: 0x1002, Data: []byte{1, 2}}}
	ss, err := ram.StoreData(values, 80)
	if err != nil || len(ss) < 2 {
		t.Fatal(err)
	}
	for i, s := range ss {
		if _, ok := c.DGI(d.AID, values[0].ID); ok {
			t.Fatal("uncommitted value")
		}
		accepted(t, exchange(t, c, header(appTAR, uint64(i+1), 1), k, s))
	}
	for _, v := range values {
		b, ok := c.DGI(d.AID, v.ID)
		if !ok || !bytes.Equal(b, v.Data) {
			t.Fatal(v.ID)
		}
		clear(b)
		again, _ := c.DGI(d.AID, v.ID)
		if !bytes.Equal(again, v.Data) {
			t.Fatal("snapshot aliased")
		}
	}
}

func wrapReq(command byte, source, next keyset.KeySet, replace bool) cmd.PutKeyRequest {
	req := cmd.PutKeyRequest{CommandVersion: keyset.KeyVersionNumber(command), Keys: next, DEK: keyset.DEK{Mode: keyset.Remote, Key: source.Keys[2], Version: source.Version}}
	if replace {
		req.Replace = source.Version
	}
	return req
}

func TestABRotationDroppedReceipt(t *testing.T) {
	for _, width := range []int{16, 24, 32} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			a, b := testkit.Keys(t, 1, width), testkit.Keys(t, 2, width)
			d := profile(t)
			d.Keys = []keyset.KeySet{a}
			c := virtual(t, d)
			keyA, keyB := secret(t, a), secret(t, b)
			h := header(appTAR, 1, 1)
			add := must(t)(ram.PutKeySetAdd(wrapReq(1, a, b, false)))
			packet := seal(t, h, encode(t, add), keyA)
			// The card applies the request, but the reply is lost on the bearer.
			_, _ = terminal(t, c, packet)
			if p := open(t, download(t, c, packet).Report, h, keyA); p.Status != scp80.CounterLow || !p.Authenticated {
				t.Fatal(p)
			}
			// Query the new set. A positive authenticated E0 response proves it
			// works without issuing a second ADD or disabling the old keys.
			info := must(t)(ram.GetKeyInfo())
			h = header(appTAR, 1, 2)
			probe := accepted(t, exchange(t, c, h, keyB, info))
			keys, err := keyset.ParseKeyInfo(probe.Data)
			if err != nil || len(keys) != 6 || keys[5].Version != 2 || keys[5].Components[0].Length != width {
				t.Fatal(keys, err)
			}
			newA := testkit.Keys(t, 3, width)
			newA.Version = 1
			// Use B for transport and A's old DEK for replacement. Corrupt the
			// third KCV to verify all-or-nothing publication.
			req := wrapReq(2, a, newA, true)
			req.Inventory = keys
			replace := must(t)(ram.PutKeySetReplace(req))
			raw := encode(t, replace)
			raw[len(raw)-2] ^= 1
			bad, err := script.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			h.CNTR++
			if last(t, exchange(t, c, h, keyB, bad)).SW != apdu.SWBadData {
				t.Fatal("accepted wrong KCV")
			}
			accepted(t, exchange(t, c, header(appTAR, 2, 1), keyA, info))
			h.CNTR++
			reply := accepted(t, exchange(t, c, h, keyB, replace))
			proof, err := cmd.ParsePutKeyResponse(reply.Data)
			if err != nil || proof.Verify(newA) != nil {
				t.Fatal(proof, err)
			}
			old := header(appTAR, 3, 1)
			if retired := download(t, c, seal(t, old, encode(t, info), keyA)); len(retired.Report)+len(retired.Submit) != 0 {
				t.Fatal("retired key accepted")
			}
			nextKey := secret(t, newA)
			accepted(t, exchange(t, c, old, nextKey, info))
			// Replace the transport set itself. The PoR is still authenticated
			// under the original packet keys, even when its KVN stays unchanged.
			newer := testkit.Keys(t, 4, width)
			newer.Version = 1
			old.CNTR++
			reply = accepted(t, exchange(t, c, old, nextKey, must(t)(ram.PutKeySetReplace(wrapReq(1, newA, newer, true)))))
			proof, err = cmd.ParsePutKeyResponse(reply.Data)
			if err != nil || proof.Verify(newer) != nil {
				t.Fatal(proof, err)
			}
			stale := open(t, download(t, c, seal(t, old, encode(t, info), secret(t, newer))).Report, old, secret(t, newer))
			if stale.Status != scp80.CounterLow || !stale.Authenticated {
				t.Fatal(stale)
			}
			old.CNTR++
			accepted(t, exchange(t, c, old, secret(t, newer), info))
		})
	}
}

func TestRetiredVersionCounter(t *testing.T) {
	d := profile(t)
	a, b := d.Keys[0], testkit.Keys(t, 2, 16)
	d.Keys = append(d.Keys, b)
	c := virtual(t, d)
	keyA, keyB := secret(t, a), secret(t, b)
	h := header(appTAR, 50, 1)
	info := must(t)(ram.GetKeyInfo())
	packet := seal(t, h, encode(t, info), keyA)
	if p := open(t, download(t, c, packet).Report, h, keyA); p.Status != scp80.OK {
		t.Fatal(p)
	}
	move := testkit.Keys(t, 3, 16)
	accepted(t, exchange(t, c, header(appTAR, 1, 2), keyB, must(t)(ram.PutKeySetReplace(wrapReq(2, a, move, true)))))
	if _, ok := c.Counter(d.AID, 1); ok {
		t.Fatal("retired set still active")
	}
	accepted(t, exchange(t, c, header(appTAR, 2, 2), keyB, must(t)(ram.PutKeySetAdd(wrapReq(2, b, a, false)))))
	c.Reset()
	if p := open(t, download(t, c, packet).Report, h, keyA); p.Status != scp80.CounterLow || !p.Authenticated {
		t.Fatal(p)
	}
}

// A compact transfer has one T=0 GET RESPONSE per packet, without
// a chaining object. A reset discards the outstanding LOAD context
// (TS 102 226 V19.0.0 §§8.2.1.0, 8.2.1.3.0, 8.2.1.4).
func TestCompactLoadContext(t *testing.T) {
	d := profile(t)
	key := secret(t, d.Keys[0])
	compact, err := ram.LoadAndInstall(testkit.CAP(t), ram.InstallParams{Instance: testkit.Instance, Compact: true}, 72)
	if err != nil {
		t.Fatal(err)
	}
	if len(compact) < 4 {
		t.Fatal("expected multiple LOAD APDUs")
	}
	for _, reset := range []bool{false, true} {
		c := virtual(t, d)
		for i, s := range compact {
			b := encode(t, s)
			if len(b) > 72 || s.Format != script.Compact || !bytes.HasSuffix(b, []byte{0, 0xc0, 0, 0, 0}) {
				t.Fatalf("compact step %d: %x", i, b)
			}
			if reset && i == 2 {
				c.Reset()
			}
			h := header(appTAR, uint64(i+1), 1)
			r := exchange(t, c, h, key, s)
			if reset && i == 2 {
				if r.Executed != 1 || last(t, r).SW != apdu.SWConditions || len(c.Registry(d.AID)) != 1 {
					t.Fatal(r)
				}
				break
			}
			if r.Executed != 2 || !bytes.Equal(accepted(t, r).Data, []byte{0}) {
				t.Fatalf("step %d: %+v", i, r)
			}
		}
		if !reset && len(c.Registry(d.AID)) != 3 {
			t.Fatal("load or installation did not complete")
		}
	}
}

// GPCS v2.3.1 §11.4.2.3, table 11-35. An unsupported qualifier
// must not discard matching entries or cancel a supported qualifier.
func TestStatusOptionalCriteria(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	key := secret(t, d.Keys[0])
	h := header(appTAR, 0, 1)
	for _, tc := range []struct {
		state registry.State
		want  apdu.StatusWord
	}{{registry.Secured, apdu.SWSuccess}, {registry.CardLocked, apdu.SWNotFound}} {
		q := cmd.StatusQuery{
			Scope:    cmd.Issuer | cmd.Applications,
			Criteria: []bertlv.TLV{{Tag: 0x9f70, Value: []byte{byte(tc.state)}}, {Tag: 0x53, Value: []byte{1}}},
			Tags:     []bertlv.Tag{0x4f},
		}
		h.CNTR++
		got := last(t, exchange(t, c, h, key, must(t)(ram.GetStatus(q))))
		if got.SW != tc.want {
			t.Errorf("state %02x: %v, want %v", tc.state, got.SW, tc.want)
			continue
		}
		if got.SW == apdu.SWSuccess {
			entries, more, err := q.ParseUICC(got)
			if err != nil || more || len(entries) != 1 || entries[0].AID != d.AID || entries[0].HasState {
				t.Fatalf("projection %x: %v", got.Data, err)
			}
		}
	}
}

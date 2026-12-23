package vcard

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-ota/scp81"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/sim"
)

type envelopeStatus apdu.StatusWord

func (sw envelopeStatus) Envelope(context.Context, cat.Envelope) (apdu.Response, error) {
	return status(apdu.StatusWord(sw)), nil
}

func TestReceiptContinuation(t *testing.T) {
	e, err := cat.SMSPP(nil, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.Command()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		sw      apdu.StatusWord
		pending bool
	}{
		{0x6100, true}, {0x9e01, true}, {0x9f02, true},
		{0x62f1, false}, {0x62f2, false}, {0x62f3, false},
		{0x6c01, false}, {0x9000, false}, {0x9101, false},
	} {
		c := &Card{gate: make(chan struct{}, 1), terminal: sim.New()}
		c.terminal.SetSecurityDomain(envelopeStatus(tc.sw))
		r, err := c.Transmit(t.Context(), a)
		if err != nil || r.SW != tc.sw || c.continuation != tc.pending {
			t.Errorf("ENVELOPE %v returned %v, %v, continuation = %t", tc.sw, r.SW, err, c.continuation)
		}
	}
}

func TestGetStatusRemainingBudget(t *testing.T) {
	for _, size := range []int{15, 25, 26} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			d := &domain{entries: make(map[aid.AID]registry.Entry)}
			add := func(id aid.AID) {
				d.entries[id] = registry.Entry{AID: id, State: registry.Loaded, HasState: true}
			}
			// Each five-byte AID yields a 15-byte E3. After the first response
			// and both R-APDU headers, 255*133 - 66 - 2*7 - 2254*15 = 25.
			for i := range 2254 {
				add(aid.AID(fmt.Sprintf("A%04d", i)))
			}
			// Two 15-byte entries would fit if the last header were overlooked.
			first := aid.AID("B" + strings.Repeat("1", size-11))
			add(first)
			add("B2222")
			r := &route{sd: d, kind: scp81.RAM, chain: &chain{kvn: 1}}
			c := new(Card)
			run := func(queries ...cmd.StatusQuery) apdu.Response {
				t.Helper()
				b := script.New(script.Definite)
				for _, q := range queries {
					a, err := cmd.GetStatus(q)
					if err != nil {
						t.Fatal(err)
					}
					b.APDU(a)
				}
				s, err := b.Build()
				if err != nil {
					t.Fatal(err)
				}
				raw, _, err := c.run(t.Context(), r, s, nil, new(scriptTail))
				if err != nil {
					t.Fatal(err)
				}
				res, err := script.ParseResponse(s.Format, raw)
				if err != nil || len(res.APDUs) != len(queries) {
					t.Fatalf("got %d replies, %v", len(res.APDUs), err)
				}
				return res.APDUs[len(res.APDUs)-1]
			}
			q := cmd.StatusQuery{Scope: cmd.LoadFiles, Search: []byte("B")}
			a := run(cmd.StatusQuery{Scope: cmd.LoadFiles, Search: []byte("A")}, q)
			if size <= 25 {
				entries, more, err := q.ParseUICC(a)
				if err != nil || !more || len(entries) != 1 || entries[0].AID != first {
					t.Fatalf("first page %v %x, %v", a.SW, a.Data, err)
				}
			} else if a.SW != 0x62f1 || len(a.Data) != 25 || !bytes.HasPrefix(a.Data, []byte{0xe3, 24}) {
				t.Fatalf("oversized entry %v %x", a.SW, a.Data)
			}
			q.Next = true
			next := run(q)
			entries, more, err := q.ParseUICC(next)
			if err != nil || more || len(entries) != 1 || entries[0].AID != "B2222" {
				t.Fatalf("next page %v %x, %v", next.SW, next.Data, err)
			}
		})
	}
}

func TestGetStatusCompactPaginationPreserves6310(t *testing.T) {
	d := &domain{entries: make(map[aid.AID]registry.Entry)}
	const total = 1500
	for i := range total {
		id := aid.AID(fmt.Sprintf("A000000000%06d", i))
		d.entries[id] = registry.Entry{
			AID:           id,
			State:         registry.Selectable,
			HasState:      true,
			HasPrivileges: true,
		}
	}
	r := &route{sd: d, kind: scp81.RAM, chain: &chain{kvn: 1, compact: true}}
	c := new(Card)
	runCompact := func(q cmd.StatusQuery) apdu.Response {
		t.Helper()
		a, err := cmd.GetStatus(q)
		if err != nil {
			t.Fatal(err)
		}
		a.Le = 0
		b := script.New(script.Compact)
		b.APDU(a)
		b.APDU(apdu.Command{INS: apdu.INSGetResponse, Le: 256})
		s, err := b.Build()
		if err != nil {
			t.Fatal(err)
		}
		raw, _, err := c.run(t.Context(), r, s, nil, new(scriptTail))
		if err != nil {
			t.Fatal(err)
		}
		res, err := script.ParseResponse(script.Compact, raw)
		if err != nil || len(res.APDUs) != 1 {
			t.Fatalf("compact reply %d entries, %v", len(res.APDUs), err)
		}
		return res.APDUs[0]
	}

	q := cmd.StatusQuery{Scope: cmd.Applications}
	first := runCompact(q)
	if first.SW != 0x6310 {
		t.Fatalf("first compact page SW = %v, want 6310", first.SW)
	}
	entries, more, err := q.ParseUICC(first)
	if err != nil || !more {
		t.Fatalf("first compact page parse: more=%v err=%v", more, err)
	}
	seen := len(entries)
	for more {
		q.Next = true
		page := runCompact(q)
		var next []registry.Entry
		next, more, err = q.ParseUICC(page)
		if err != nil {
			t.Fatalf("subsequent compact page: SW=%v err=%v", page.SW, err)
		}
		seen += len(next)
	}
	if seen != total {
		t.Fatalf("compact pagination returned %d applications, want %d", seen, total)
	}
}

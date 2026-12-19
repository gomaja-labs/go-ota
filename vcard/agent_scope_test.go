package vcard_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-ota/push"
	"github.com/gomaja-labs/go-ota/ram"
	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/scp81"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/vcard"
	tlspsk "github.com/gomaja-labs/go-tls-psk"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/fcp"
	"github.com/gomaja-labs/go-uicc/fs"
	"github.com/gomaja-labs/go-uicc/sim"
)

func cardAgent(t *testing.T, c *vcard.Card) *scp81.Agent {
	t.Helper()
	a, err := c.Agent(aid.GPISD, vcard.AgentOptions{Host: "ras.example", URI: "/start", From: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func runAgent(t *testing.T, a *scp81.Agent, commands ...scp81.Message) []scp81.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	left, right := net.Pipe()
	defer func() { _ = left.Close(); _ = right.Close() }()
	var requests []scp81.Message
	done := make(chan error, 1)
	go func() {
		done <- scp81.Serve(ctx, left, scp81.Principal{Identity: "test"}, func(_ context.Context, _ scp81.Principal, req scp81.Message) (scp81.Message, error) {
			i := len(requests)
			requests = append(requests, req)
			if i == len(commands) {
				return scp81.Message{Code: 204}, nil
			}
			return commands[i], nil
		})
	}()
	agentErr := a.Run(ctx, right)
	_ = right.Close()
	if serverErr := <-done; serverErr != nil || agentErr != nil || len(requests) != len(commands)+1 {
		t.Fatal(serverErr, agentErr, len(requests))
	}
	return requests[1:]
}

func TestCommandSessionBoundaries(t *testing.T) {
	c := virtual(t, profile(t))
	sel, err := apdu.SelectFile(fs.EFHPPLMN)
	if err != nil {
		t.Fatal(err)
	}
	sel.P2, sel.Le = 12, 0
	read, err := apdu.ReadBinary(0, 1)
	if err != nil {
		t.Fatal(err)
	}
	msg := func(step byte, cmd apdu.Command) scp81.Message {
		s := must(t)(script.New(script.Definite).Chain(step).APDU(cmd).Build())
		return scp81.Message{Code: 200, Kind: scp81.RFM, Target: aid.USIM, NextURI: "/next", Body: encode(t, s)}
	}
	first, final := msg(script.FirstPersistent, sel), msg(script.Last, read)
	other := scp81.Message{Code: 200, Kind: scp81.RAM, NextURI: "/next", Body: encode(t, must(t)(ram.GetKeyInfo()))}
	decode := func(m scp81.Message) script.Response {
		t.Helper()
		r, e := script.ParseResponse(script.Definite, m.Body)
		if e != nil || m.ScriptStatus != scp81.Delivered {
			t.Fatal(m, e)
		}
		return r
	}
	a := cardAgent(t, c)
	replies := runAgent(t, a, first, final)
	accepted(t, decode(replies[0]))
	if got := accepted(t, decode(replies[1])).Data; len(got) != 1 || got[0] != 6 {
		t.Fatal(got)
	}
	orphan := func(m scp81.Message) {
		t.Helper()
		r := decode(m)
		if r.Failure == nil || r.Failure.Tag != script.Chaining || r.Failure.Code != 1 {
			t.Errorf("restored a closed command session: %+v", r)
		}
	}
	accepted(t, decode(runAgent(t, a, first)[0]))
	orphan(runAgent(t, cardAgent(t, c), final)[0])
	orphan(runAgent(t, a, first, other, final)[2])
	accepted(t, decode(runAgent(t, a, first)[0]))
	c.Reset()
	orphan(runAgent(t, cardAgent(t, c), final)[0])
}

func TestTriggerKeyAssociation(t *testing.T) {
	d := profile(t)
	k, err := keyset.NewKey(2, keyset.AES, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	d.TLSDEK = &keyset.DEK{Mode: keyset.TLSKeySet, Key: k, PSKID: 1, Version: 0x40}
	c := virtual(t, d)
	sec := &push.Security{Identity: "selected", KeyVersion: 0x40, KeyID: 1}
	opts := vcard.AgentOptions{Host: "ras.example", URI: "/", From: "test", Trigger: push.Trigger{Security: sec}}
	a, err := c.Agent(d.AID, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range [][2]byte{{0x41, 1}, {0x40, 2}} {
		sec.KeyVersion, sec.KeyID = x[0], x[1]
		if _, err := c.Agent(d.AID, opts); !errors.Is(err, vcard.ErrConfig) {
			t.Errorf("inconsistent PSK reference %x: %v", x, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	if err := a.RunPSK(ctx, client, &tlspsk.Config{Identity: []byte("different"), PSK: make([]byte, 16)}); !errors.Is(err, scp81.ErrSession) {
		t.Fatalf("mismatched PSK identity reached handshake: %v", err)
	}
}

func TestResetDuringSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	c := virtual(t, profile(t))
	a := cardAgent(t, c)
	other := cardAgent(t, c)
	left, right := net.Pipe()
	defer func() { _ = left.Close(); _ = right.Close() }()
	if err := left.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, right) }()
	var first [512]byte
	n, err := left.Read(first[:])
	if err != nil {
		t.Fatal(err)
	}
	if m, err := (scp81.Profile{}).Parse(first[:n]); err != nil || m.URI != "/start" {
		t.Fatal(m, err)
	}
	for _, x := range []*scp81.Agent{a, other} {
		if err := x.Run(ctx, right); !errors.Is(err, scp81.ErrSession) {
			t.Fatalf("parallel session: %v", err)
		}
	}
	c.Reset()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := a.Run(ctx, right); !errors.Is(err, scp81.ErrSession) {
		t.Fatal("stale agent", err)
	}
	runAgent(t, cardAgent(t, c))
}

const (
	directoryApp aid.AID = "\xf0\x00\x00\x00\x01"
	sharedApp    aid.AID = "\xf0\x00\x00\x00\x02"
)

func scopedCard(t *testing.T, d vcard.Domain) *vcard.Card {
	t.Helper()
	d.RFM = map[aid.TAR]vcard.RFMRoute{
		fileTAR:             {App: directoryApp, ADF: aid.USIM},
		aid.TARExpandedUICC: {App: sharedApp},
	}
	f := files(t)
	if err := f.AddFile("", fs.Path{fs.EFICCID}, sim.File{Structure: fcp.Transparent, Data: []byte{0x42}, NoSFI: true}); err != nil {
		t.Fatal(err)
	}
	c, err := vcard.New(f, d)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRFMApplicationScope(t *testing.T) {
	d := profile(t)
	c := scopedCard(t, d)
	sharedRead := must(t)(rfm.ReadEF(rfm.Transparent(fs.Path{fs.EFICCID}, 1)))
	appRead := must(t)(rfm.ReadEF(hp))
	message := func(target aid.AID, read script.Script) scp81.Message {
		return scp81.Message{Code: 200, Kind: scp81.RFM, NextURI: "/result", Target: target, Body: encode(t, read)}
	}
	got := runAgent(t, cardAgent(t, c),
		message(sharedApp, sharedRead), message(directoryApp, appRead),
		message(aid.USIM, appRead), message(directoryApp, sharedRead), message(sharedApp, sharedRead))
	if m := got[2]; m.ScriptStatus != scp81.UnknownApplication || len(m.Body) != 0 {
		t.Errorf("ADF used for HTTP routing: %+v", m)
	}
	denied, err := script.ParseResponse(script.Definite, got[3].Body)
	if err != nil || last(t, denied).SW.Success() {
		t.Fatalf("shared file via ADF: %+v %v", denied, err)
	}
	for i, want := range map[int]byte{0: 0x42, 1: 6, 4: 0x42} {
		m := got[i]
		r, err := script.ParseResponse(script.Definite, m.Body)
		if err != nil || m.ScriptStatus != scp81.Delivered || !bytes.Equal(accepted(t, r).Data, []byte{want}) {
			t.Fatalf("HTTP route %d: %+v, %v", i, r, err)
		}
	}
	k := secret(t, d.Keys[0])
	for i, tc := range []struct {
		tar  aid.TAR
		read script.Script
		want byte
	}{{aid.TARExpandedUICC, sharedRead, 0x42}, {fileTAR, appRead, 6}} {
		r := exchange(t, c, header(tc.tar, uint64(i+1), 1), k, tc.read)
		if b := accepted(t, r).Data; !bytes.Equal(b, []byte{tc.want}) {
			t.Errorf("SMS route %06x read %x", tc.tar, b)
		}
	}
}

func TestRFMProvisioning(t *testing.T) {
	for _, route := range []vcard.RFMRoute{{}, {App: "bad"}, {App: aid.ISIM, ADF: "bad"}, {App: aid.USIM}} {
		d := profile(t)
		d.RFM[aid.TARExpandedUICC] = route
		if _, err := vcard.New(files(t), d); !errors.Is(err, vcard.ErrConfig) {
			t.Errorf("accepted missing, invalid or ambiguous scope %+v: %v", route, err)
		}
	}
	d := profile(t)
	d.RFM[aid.TARExpandedUICC] = d.RFM[fileTAR]
	if _, err := vcard.New(files(t), d); err != nil {
		t.Fatal("alias for the same scope", err)
	}
}

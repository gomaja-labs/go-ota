package vcard_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-ota/internal/testkit"
	"github.com/gomaja-labs/go-ota/push"
	"github.com/gomaja-labs/go-ota/ram"
	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/scp81"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/vcard"
	tlspsk "github.com/gomaja-labs/go-tls-psk"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/ef/usim"
	"github.com/gomaja-labs/go-uicc/fs"
)

func TestTriggerToTLS(t *testing.T) {
	t.Run("length", func(t *testing.T) { triggerToTLS(t, scp81.Profile{}) })
	t.Run("chunked", func(t *testing.T) { triggerToTLS(t, scp81.Profile{Chunked: true}) })
	t.Run("isd-r", func(t *testing.T) { triggerToTLS(t, scp81.Profile{SGP02: true, ChunkSize: 13}) })
}

func triggerToTLS(t *testing.T, cfgHTTP scp81.Profile) {
	d := profile(t)
	dek, err := keyset.NewKey(2, keyset.AES, bytes.Repeat([]byte{0x4a}, 16))
	if err != nil {
		t.Fatal(err)
	}
	d.TLSDEK = &keyset.DEK{Mode: keyset.TLSKeySet, Key: dek, PSKID: 1, Version: 0x40}
	trigger := push.Trigger{Host: "ras.example", AgentID: "card-1", URI: "/init", Security: &push.Security{Identity: "card-psk", KeyVersion: 0x40, KeyID: 1}}
	if cfgHTTP.SGP02 {
		const eid = "89001012012341234012345678901224"
		d.AID, d.RAM = aid.ISDR, []aid.TAR{aid.TARISDR}
		trigger.AgentID, err = scp81.ISDRFrom(eid)
		if err != nil {
			t.Fatal(err)
		}
		trigger.Security.Identity, err = scp81.ISDRIdentity(eid, 1, 0x40)
		if err != nil {
			t.Fatal(err)
		}
	}
	c := scopedCard(t, d)
	key := secret(t, d.Keys[0])
	h := header(d.RAM[0], 1, 1)
	payload, err := trigger.Encode(d.Profile)
	if err != nil {
		t.Fatal(err)
	}
	ack, _ := terminal(t, c, seal(t, h, payload, key))
	p := open(t, ack, h, key)
	if !p.Authenticated || p.Status != scp80.OK || len(p.Data) != 0 {
		t.Fatal(p)
	}
	queue := c.Requests()
	if len(queue) != 1 || queue[0].Domain != d.AID || *queue[0].Trigger.Security != *trigger.Security || len(c.Requests()) != 0 {
		t.Fatal(queue)
	}
	a, err := c.Agent(d.AID, vcard.AgentOptions{
		Profile: cfgHTTP, Trigger: queue[0].Trigger, ExpectContinue: true, ContinueTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	if a.ContinueTimeout != 2*time.Second {
		t.Fatalf("continue timeout %v", a.ContinueTimeout)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	psk := bytes.Repeat([]byte{0x35}, 16)
	cfg := &tlspsk.Config{Identity: []byte(trigger.Security.Identity), PSK: psk}
	serverConfig := &tlspsk.Config{PSKLength: 16, LookupPSK: func(_ context.Context, id []byte) (tlspsk.PSKResult, error) {
		if string(id) != trigger.Security.Identity {
			return tlspsk.PSKResult{}, nil
		}
		return tlspsk.PSKResult{Keys: [][]byte{psk}}, nil
	}}
	two := testkit.Keys(t, 2, 16)
	set := must(t)(ram.PutKeySetAdd(cmd.PutKeyRequest{CommandVersion: d.TLSDEK.Version, DEK: *d.TLSDEK, Keys: two}))
	update := must(t)(rfm.SafeUpdateEF(hp, usim.HPPLMN(9)))
	shared := must(t)(rfm.ReadEF(rfm.Transparent(fs.Path{fs.EFICCID}, 1)))
	if cfgHTTP.SGP02 {
		set.Format, update.Format, shared.Format = script.Indefinite, script.Indefinite, script.Indefinite
	}
	write := encode(t, update)
	ramBytes := encode(t, set)
	sharedBytes := encode(t, shared)
	count := 0
	handle := func(_ context.Context, peer scp81.Principal, m scp81.Message) (scp81.Message, error) {
		count++
		bad := func(reason string) (scp81.Message, error) {
			return scp81.Message{}, fmt.Errorf("round %d: %s", count, reason)
		}
		if peer.Identity != trigger.Security.Identity || m.Host != trigger.Host || m.From != trigger.AgentID {
			return bad("incorrect agent")
		}
		switch count {
		case 1:
			if m.URI != "/init" {
				return bad("URI")
			}
			return scp81.Message{Code: 200, Kind: scp81.RAM, Body: ramBytes, NextURI: "/keys"}, nil
		case 2:
			response, err := script.ParseResponse(set.Format, m.Body)
			if err != nil || len(response.APDUs) != 1 || m.Chunked != (cfgHTTP.Chunked || cfgHTTP.SGP02) {
				return bad("key result")
			}
			proof, err := cmd.ParsePutKeyResponse(response.APDUs[0].Data)
			if err != nil || proof.Verify(two) != nil {
				return bad("KCV")
			}
			return scp81.Message{Code: 200, Kind: scp81.RFM, Target: aid.USIM, Body: write, NextURI: "/unknown"}, nil
		case 3:
			if m.ScriptStatus != scp81.UnknownApplication || len(m.Body) != 0 {
				return bad("unexpected delivery")
			}
			return scp81.Message{Code: 200, Kind: scp81.RFM, Target: directoryApp, Body: write, NextURI: "/evidence"}, nil
		case 4:
			e, err := rfm.ParseEvidence(hp, m.Body)
			if err != nil || e.Before.Value != usim.HPPLMN(6) || e.After.Value != usim.HPPLMN(9) {
				return bad("read-back")
			}
			return scp81.Message{Code: 200, Kind: scp81.RFM, Target: sharedApp, Body: sharedBytes, NextURI: "/shared"}, nil
		case 5:
			r, err := script.ParseResponse(shared.Format, m.Body)
			if err != nil || m.URI != "/shared" || m.ScriptStatus != scp81.Delivered || m.Kind != scp81.RFM || r.Failure != nil || len(r.APDUs) == 0 {
				return bad("shared MF response")
			}
			last := r.APDUs[len(r.APDUs)-1]
			if !last.SW.Success() || !bytes.Equal(last.Data, []byte{0x42}) {
				return bad("shared MF data")
			}
			return scp81.Message{Code: 204}, nil
		}
		return bad("too many requests")
	}
	done := make(chan error, 1)
	go func() { done <- (scp81.Server{Profile: a.Profile}).ServePSK(ctx, server, serverConfig, handle) }()
	agentErr := a.RunPSK(ctx, client, cfg)
	if serverErr := <-done; serverErr != nil || agentErr != nil || count != 5 {
		t.Fatal(serverErr, agentErr, count)
	}
	// The new SCP80 set can read the EF changed by the SCP81 session.
	got := accepted(t, exchange(t, c, header(fileTAR, 1, 2), secret(t, two), must(t)(rfm.ReadEF(hp))))
	if !bytes.Equal(got.Data, []byte{9}) {
		t.Fatal(got)
	}
}

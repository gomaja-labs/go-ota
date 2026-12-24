package vcard_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/scp81"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/smspp"
	"github.com/gomaja-labs/go-ota/vcard"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/ef/usim"
	"github.com/gomaja-labs/go-uicc/fcp"
	"github.com/gomaja-labs/go-uicc/fs"
	"github.com/gomaja-labs/go-uicc/sim"
)

func TestMalformedPushReceipt(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	for i, data := range [][]byte{{0x81}, {0x81, 1, 0x83}, {0x81, 3, 0xb3, 1, 1}} {
		h := header(appTAR, uint64(i+1), 1)
		packet := seal(t, h, data, k)
		b, commands := terminal(t, c, packet)
		p := open(t, b, h, k)
		if !p.Authenticated || p.Status != scp80.OK || len(p.Data) != 0 || len(commands) != 0 || len(c.Requests()) != 0 {
			t.Fatalf("trigger %x: %+v, %d commands", data, p, len(commands))
		}
		if n, ok := c.Counter(d.AID, 1); !ok || n != h.CNTR {
			t.Fatalf("counter %d", n)
		}
		if got := open(t, download(t, c, packet).Report, h, k); got.Status != scp80.CounterLow || !got.Authenticated {
			t.Fatalf("replayed malformed trigger: %+v", got)
		}
	}
	h := header(appTAR, 4, 1)
	h.SPI[1] = 0x1a // PoR on error
	if got := download(t, c, seal(t, h, []byte{0x81, 1}, k)); len(got.Report)+len(got.Submit) != 0 || len(c.Requests()) != 0 {
		t.Fatalf("unexpected trigger or PoR: %+v", got)
	}
}

func TestAdminBadFormat(t *testing.T) {
	c := virtual(t, profile(t))
	a := cardAgent(t, c)
	read := encode(t, must(t)(rfm.ReadEF(hp)))
	commands := []scp81.Message{
		{Code: 200, Kind: scp81.RAM, NextURI: "/result", Body: []byte{0xff}},
		{Code: 200, Kind: scp81.RFM, Target: aid.USIM, NextURI: "/result", Body: []byte{0, 0xb0, 0, 0, 1}},
		{Code: 200, Kind: scp81.RFM, Target: aid.ISIM, NextURI: "/result", Body: []byte{0xff}},
		{Code: 200, Kind: scp81.RFM, Target: aid.USIM, NextURI: "/result", Body: read},
	}
	got := runAgent(t, a, commands...)
	for i, m := range got[:2] {
		if m.ScriptStatus != scp81.Delivered || m.Kind != commands[i].Kind || !bytes.Equal(m.Body, []byte{0xab, 6, 0x80, 1, 1, 0x90, 1, 1}) {
			t.Errorf("unknown outer tag: status %q body %x", m.ScriptStatus, m.Body)
		}
	}
	if got[2].ScriptStatus != scp81.UnknownApplication || len(got[2].Body) != 0 {
		t.Errorf("unknown target: %+v", got[2])
	}
	r, err := script.ParseResponse(script.Definite, got[3].Body)
	if err != nil || !bytes.Equal(accepted(t, r).Data, []byte{6}) {
		t.Fatal(err, r)
	}
}

func TestPrematureEOCNoExecution(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	update := must(t)(rfm.UpdateEF(hp, usim.HPPLMN(9)))
	update.Format = script.Indefinite
	invalid := append(encode(t, update), 0x22, 5, 0, 0xb0, 0, 0, 1, 0, 0)
	h := header(fileTAR, 1, 1)
	por := open(t, download(t, c, seal(t, h, invalid, k)).Report, h, k)
	if !por.Authenticated || por.Status != scp80.OK || !bytes.Equal(por.Data, []byte{0xaf, 0x80, 0x90, 1, 2, 0, 0}) {
		t.Errorf("unexpected response: %+v", por)
	}
	r := exchange(t, c, header(fileTAR, 2, 1), k, must(t)(rfm.ReadEF(hp)))
	if b := accepted(t, r).Data; !bytes.Equal(b, []byte{6}) {
		t.Fatalf("malformed script changed EF to %x", b)
	}
}

func TestEarlyResponseSubmission(t *testing.T) {
	for _, tc := range []struct {
		name     string
		overflow bool
	}{{"explicit-submit", false}, {"report-overflow", true}} {
		t.Run(tc.name, func(t *testing.T) {
			d := profile(t)
			k := secret(t, d.Keys[0])
			h := header(fileTAR, 1, 1)
			s := must(t)(rfm.SafeUpdateEF(hp, usim.HPPLMN(7)))
			if tc.overflow {
				read := must(t)(rfm.ReadEF(rfm.Transparent(fs.Path{fs.ADF, largeFID}, 320)))
				read.Commands = append(read.Commands, s.Commands[len(s.Commands)-2:]...)
				s = read
			} else {
				h.SPI[1] |= 0x20
			}
			ack, actions := terminal(t, virtual(t, d), seal(t, h, encode(t, s), k))
			if tc.overflow {
				p := open(t, ack, h, k)
				if !p.Authenticated || p.Status != scp80.ViaSubmit || len(actions) != 4 {
					t.Fatalf("ack %+v, %d actions", p, len(actions))
				}
			} else if len(ack) != 0 || len(actions) != 2 {
				t.Fatalf("ack %x, %d actions", ack, len(actions))
			}
			if actions[len(actions)-1].Details.Type != cat.CmdRefresh {
				t.Fatalf("last action %x, want REFRESH", actions[len(actions)-1].Details.Type)
			}
			var mo []smspp.TPDU
			for i, p := range actions[:len(actions)-1] {
				if p.Details.Type != cat.CmdSendSM {
					t.Fatalf("action %d = %x, want SEND SHORT MESSAGE", i, p.Details.Type)
				}
				for _, obj := range p.Objects {
					if obj.Tag == cat.TagSMSPointToPoint {
						part, err := smspp.ParseSubmit(obj.Value)
						if err != nil {
							t.Fatal(err)
						}
						mo = append(mo, part)
					}
				}
			}
			raw, err := smspp.ExtractPoRFromSubmit(mo)
			if err != nil {
				t.Fatal(err)
			}
			por := open(t, raw, h, k)
			r, err := script.ParseResponse(s.Format, por.Data)
			if !por.Authenticated || por.Status != scp80.OK || err != nil || r.Executed != len(s.Commands)-1 {
				t.Fatal(por, r, err)
			}
			accepted(t, r)
		})
	}
}

func TestEarlyResponseErrorAction(t *testing.T) {
	d := profile(t)
	d.Actions = map[byte]cat.Proactive{1: {Details: cat.CommandDetails{Number: 1, Type: 0x20}, Destination: cat.Earpiece}}
	h := header(fileTAR, 1, 1)
	h.SPI[1] |= 0x20
	s := must(t)(script.New(script.Definite).Immediate([]byte{1}).OnError([]byte{1}).EarlyResponse().APDU(apdu.Command{INS: 0xff}).Build())
	_, actions := terminal(t, virtual(t, d), seal(t, h, encode(t, s), secret(t, d.Keys[0])))
	if len(actions) != 3 || actions[0].Details.Type != 0x20 || actions[1].Details.Type != cat.CmdSendSM || actions[2].Details.Type != 0x20 {
		t.Fatalf("expected tone, receipt, error tone: %+v", actions)
	}
}

func TestUnusedCipherKeyRoute(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(fileTAR, 1, 1)
	h.SPI, h.KIc = scp80.SPI{0x12, 9}, 0
	packet := seal(t, h, encode(t, must(t)(rfm.ReadEF(hp))), k)
	// KIc and PCNTR are unused but remain covered by the checksum.
	packet[5], packet[15] = 0xe2, 0xfe
	tag, err := k.CC(append(bytes.Clone(packet[:16]), packet[24:]...), 8)
	if err != nil {
		t.Fatal(err)
	}
	copy(packet[16:], tag)
	got := open(t, download(t, c, packet).Report, h, k)
	r, err := script.ParseResponse(script.Definite, got.Data)
	if err != nil || !got.Authenticated || got.Status != scp80.OK || !bytes.Equal(accepted(t, r).Data, []byte{6}) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestISDRUnknownTemplate(t *testing.T) {
	d := profile(t)
	d.AID, d.RAM = aid.ISDR, []aid.TAR{aid.TARISDR}
	c := virtual(t, d)
	from, err := scp81.ISDRFrom("89001012012341234012345678901224")
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Agent(d.AID, vcard.AgentOptions{Host: "ras.example", URI: "/start", From: from, Profile: scp81.Profile{SGP02: true}})
	if err != nil {
		t.Fatal(err)
	}
	// Send an unknown template through a peer using generic HTTP framing.
	// Only the card's application handler may turn this into a response.
	invalid := scp81.Message{Code: 200, Kind: scp81.RAM, NextURI: "/result", Chunked: true, Body: []byte{0xff, 0}}
	if _, err := a.Profile.Marshal(invalid); !errors.Is(err, scp81.ErrHTTP) {
		t.Fatalf("invalid outbound template: %v", err)
	}
	wire, err := invalid.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (scp81.Profile{SGP02: true}).Parse(wire); !errors.Is(err, scp81.ErrHTTP) {
		t.Fatalf("strict codec: %v", err)
	}
	for _, tag := range []byte{0xaa, 0xae} {
		bad := invalid
		bad.Body = []byte{tag, 0}
		raw, err := bad.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Profile.Parse(raw); !errors.Is(err, scp81.ErrHTTP) {
			t.Fatalf("invalid known template %02x: %v", tag, err)
		}
	}
	r := runAgent(t, a, invalid)[0]
	if r.ScriptStatus != scp81.Delivered || !r.Chunked || !bytes.Equal(r.Body, []byte{0xaf, 0x80, 0x90, 1, 1, 0, 0}) {
		t.Fatalf("unexpected result %+v", r)
	}
}

func earlyStore(t *testing.T) script.Script {
	t.Helper()
	before, err := cmd.StoreDGIs([]cmd.DGI{{ID: 0x101, Data: []byte{1}}}, 255)
	if err != nil {
		t.Fatal(err)
	}
	after, err := cmd.StoreDGIs([]cmd.DGI{{ID: 0x101, Data: []byte{2}}}, 255)
	if err != nil {
		t.Fatal(err)
	}
	return must(t)(script.New(script.Definite).APDU(before[0]).EarlyResponse().APDU(after[0]).Build())
}

func TestEarlyResponseDelivery(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(appTAR, 1, 1)
	packet := seal(t, h, encode(t, earlyStore(t)), k)
	por := open(t, download(t, c, packet).Report, h, k)
	r, err := script.ParseResponse(script.Definite, por.Data)
	if err != nil || !por.Authenticated || r.Executed != 2 || len(r.APDUs) != 1 {
		t.Fatal(por, r, err)
	}
	checkDGI(t, c, 1)
	if err := c.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkDGI(t, c, 2)
	if n, ok := c.Counter(d.AID, 1); !ok || n != 1 {
		t.Fatalf("resumed counter %d", n)
	}
}

func checkDGI(t *testing.T, c *vcard.Card, want byte) {
	t.Helper()
	if got, _ := c.DGI(aid.GPISD, 0x101); !bytes.Equal(got, []byte{want}) {
		t.Fatalf("DGI = %x, want %02x", got, want)
	}
}

func TestEarlyResponseCancellation(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(appTAR, 1, 1)
	receipt := download(t, c, seal(t, h, encode(t, earlyStore(t)), k))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.Resume(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := c.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkDGI(t, c, 2)
	por := open(t, receipt.Report, h, k)
	r, err := script.ParseResponse(script.Definite, por.Data)
	if err != nil || !por.Authenticated || r.Executed != 2 {
		t.Fatal(por, r, err)
	}
}

func TestEarlyResponseEnvelope(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(appTAR, 1, 1)
	report, _ := terminal(t, c, seal(t, h, encode(t, earlyStore(t)), k))
	if p := open(t, report, h, k); !p.Authenticated || p.Status != scp80.OK {
		t.Fatal(p)
	}
	checkDGI(t, c, 1)
	// A subsequent packet automatically resumes the interrupted script.
	if p := download(t, c, seal(t, header(appTAR, 2, 1), []byte{0xff}, k)); len(p.Report) == 0 {
		t.Fatal("missing second receipt")
	}
	checkDGI(t, c, 2)
}

func TestEarlyResponseAgent(t *testing.T) {
	c := virtual(t, profile(t))
	a := cardAgent(t, c)
	execute := a.Execute
	a.Execute = func(ctx context.Context, m scp81.Message) (scp81.Result, error) {
		result, err := execute(ctx, m)
		checkDGI(t, c, 1)
		return result, err
	}
	body := encode(t, earlyStore(t))
	got := runAgent(t, a, scp81.Message{Code: 200, Kind: scp81.RAM, NextURI: "/result", Body: body})
	r, err := script.ParseResponse(script.Definite, got[0].Body)
	if err != nil || r.Executed != 2 {
		t.Fatal(r, err)
	}
	checkDGI(t, c, 2)
}

func TestEarlyResponseSubmitBoundary(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(appTAR, 1, 1)
	h.SPI[1] |= 0x20
	parts, err := smspp.Deliver(seal(t, h, encode(t, earlyStore(t)), k), smspp.Options{Originator: address})
	if err != nil || len(parts) != 1 {
		t.Fatal(len(parts), err)
	}
	envelope, err := smspp.EnvelopeSMSPP(parts[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Transmit(t.Context(), envelope)
	if err != nil || r.SW.SW1() != 0x91 {
		t.Fatal(r, err)
	}
	if err := c.Resume(t.Context()); err == nil {
		t.Fatal("resumed before FETCH")
	}
	checkDGI(t, c, 1)
	fetch, err := cat.Fetch(r.SW.Length())
	if err != nil {
		t.Fatal(err)
	}
	r, err = c.Transmit(t.Context(), fetch)
	if err != nil || !r.SW.Success() {
		t.Fatal(r, err)
	}
	p, err := cat.ParseProactive(r.Data)
	if err != nil || p.Details.Type != cat.CmdSendSM {
		t.Fatal(p, err)
	}
	checkDGI(t, c, 1)
	response, err := cat.TerminalResponse(p.Details, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, err = c.Transmit(t.Context(), response); err != nil || r.SW != apdu.SWSuccess {
		t.Fatal(r, err)
	}
	checkDGI(t, c, 2)
}

func TestEarlyResponseGetResponse(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(appTAR, 1, 1)
	body := encode(t, earlyStore(t))
	parts, err := smspp.Deliver(seal(t, h, body, k), smspp.Options{Originator: address})
	if err != nil || len(parts) != 1 {
		t.Fatal(len(parts), err)
	}
	env, err := smspp.EnvelopeSMSPP(parts[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	r, err := c.Transmit(ctx, env)
	if err != nil || !r.SW.MoreData() {
		t.Fatal(r, err)
	}
	get := apdu.Command{INS: apdu.INSGetResponse, Le: 1}
	if wrong, err := c.Transmit(ctx, get); err != nil || wrong.SW.SW1() != 0x6c {
		t.Fatal(wrong, err)
	}
	for _, invalid := range []apdu.Command{{INS: apdu.INSGetResponse, P1: 1, Le: 256}, {INS: apdu.INSGetResponse}} {
		if wrong, err := c.Transmit(ctx, invalid); err != nil || wrong.SW.Success() {
			t.Fatal(wrong, err)
		}
	}
	if err := c.Resume(ctx); err == nil {
		t.Error("resumed before GET RESPONSE")
	}
	if _, err := c.Download(ctx, seal(t, header(appTAR, 2, 1), body, k), address); err == nil {
		t.Error("accepted a second download before GET RESPONSE")
	}
	a := cardAgent(t, c)
	scoped, release, err := a.BeginSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Execute(scoped, scp81.Message{Code: 200, Kind: scp81.RAM, Body: body})
	release()
	if err == nil {
		t.Error("accepted an agent script before GET RESPONSE")
	}
	if n, _ := c.Counter(d.AID, 1); n != 1 {
		t.Fatalf("consumed counter %d", n)
	}
	checkDGI(t, c, 1)
	if busy, err := c.Transmit(ctx, env); err != nil || busy.SW != apdu.SWBusy {
		t.Fatal(busy, err)
	}
	get.Le = r.SW.Length()
	report, err := c.Transmit(ctx, get)
	if err != nil || !report.SW.Success() || len(report.Data) < 3 || !open(t, report.Data[3:], h, k).Authenticated {
		t.Fatal(report, err)
	}
	checkDGI(t, c, 1)
	if err := c.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	checkDGI(t, c, 2)
}

func TestEarlyResponse255Submits(t *testing.T) {
	d := profile(t)
	d.MO.Ref16Bit = true
	f := files(t)
	const fid = 0x6f77
	if err := f.AddFile(aid.USIM, fs.Path{fid}, sim.File{Structure: fcp.Transparent, NoSFI: true, Data: make([]byte, 16880)}); err != nil {
		t.Fatal(err)
	}
	c, err := vcard.New(f, d)
	if err != nil {
		t.Fatal(err)
	}
	k := secret(t, d.Keys[0])
	h := header(fileTAR, 1, 1)
	h.SPI[1] |= 0x20
	sel, err := apdu.SelectFile(fid)
	if err != nil {
		t.Fatal(err)
	}
	sel.Le, sel.P2 = 0, 12
	read := apdu.Command{INS: apdu.INSReadBinary, Le: 256}
	s := must(t)(script.New(script.Definite).APDU(sel).APDU(read).APDU(read).EarlyResponse().Build())
	update := must(t)(rfm.SafeUpdateEF(hp, usim.HPPLMN(7)))
	s.Commands = append(s.Commands, update.Commands[len(update.Commands)-1])
	_, actions := terminal(t, c, seal(t, h, encode(t, s), k))
	if len(actions) != 256 || actions[255].Details.Type != cat.CmdRefresh {
		t.Fatalf("expected 255 submissions followed by REFRESH, got %d commands", len(actions))
	}
	var parts []smspp.TPDU
	for i, p := range actions[:255] {
		if p.Details.Type != cat.CmdSendSM || p.Details.Number != byte(i%254+1) {
			t.Fatalf("part %d: %+v", i+1, p.Details)
		}
		for _, o := range p.Objects {
			if o.Tag == cat.TagSMSPointToPoint {
				part, err := smspp.ParseSubmit(o.Value)
				if err != nil {
					t.Fatal(err)
				}
				parts = append(parts, part)
			}
		}
	}
	raw, err := smspp.ExtractPoRFromSubmit(parts)
	if err != nil || !open(t, raw, h, k).Authenticated {
		t.Fatal(err)
	}
}

func TestEarlyResponseEnqueueFailure(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	h := header(appTAR, 1, 1)
	h.SPI[1] |= 0x20
	parts, err := smspp.Deliver(seal(t, h, encode(t, earlyStore(t)), k), smspp.Options{Originator: address})
	if err != nil || len(parts) != 1 {
		t.Fatal(len(parts), err)
	}
	raw, err := parts[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// The service centre address makes SEND SHORT MESSAGE too large for FETCH.
	env, err := cat.SMSPP(bytes.Repeat([]byte{0x91}, 220), raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Envelope(t.Context(), env); err == nil {
		t.Fatal("expected enqueue failure")
	}
	if err := c.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkDGI(t, c, 1)
}

func TestEarlyResponseAgentRetry(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	a := cardAgent(t, c)
	body := encode(t, earlyStore(t))
	k := secret(t, d.Keys[0])
	packet := seal(t, header(appTAR, 1, 1), []byte{0xff}, k)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var result []byte
	for attempt := range 2 {
		server, client := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx, client); _ = client.Close() }()
		err := scp81.Serve(ctx, server, scp81.Principal{Identity: "test"}, func(_ context.Context, _ scp81.Principal, req scp81.Message) (scp81.Message, error) {
			if req.URI == "/start" && attempt == 0 {
				return scp81.Message{Code: 200, Kind: scp81.RAM, Body: body, NextURI: "/result"}, nil
			}
			if req.URI != "/result" || req.Resume != (attempt == 1) || len(req.Body) == 0 {
				t.Errorf("unexpected result %+v", req)
			}
			checkDGI(t, c, 1)
			if attempt == 0 {
				result = bytes.Clone(req.Body)
				_ = server.Close()
			} else if !bytes.Equal(req.Body, result) {
				t.Errorf("retried result %x, want %x", req.Body, result)
			}
			return scp81.Message{Code: 204}, nil
		})
		_ = server.Close()
		runErr := <-done
		if attempt == 0 {
			if err == nil || runErr == nil {
				t.Fatal("lost acknowledgement", err, runErr)
			}
			checkDGI(t, c, 1)
			if _, err := c.Download(ctx, packet, address); err == nil {
				t.Fatal("SMS replaced a suspended script between attempts")
			}
			other := cardAgent(t, c)
			scoped, release, err := other.BeginSession(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = other.Execute(scoped, scp81.Message{Code: 200, Kind: scp81.RAM, Body: body})
			release()
			if !errors.Is(err, scp81.ErrSession) {
				t.Fatalf("competing agent on suspended route: %v", err)
			}
		} else if err != nil || runErr != nil {
			t.Fatal(err, runErr)
		}
	}
	checkDGI(t, c, 2)
	if len(download(t, c, packet).Report) == 0 {
		t.Fatal("route still reserved after acknowledgement")
	}
}

func TestEarlyResponseAgentInterleavedSMS(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	a := cardAgent(t, c)
	k := secret(t, d.Keys[0])
	packet := seal(t, header(appTAR, 1, 1), []byte{0xff}, k)
	execute := a.Execute
	a.Execute = func(ctx context.Context, m scp81.Message) (scp81.Result, error) {
		res, err := execute(ctx, m)
		if _, smsErr := c.Download(ctx, packet, address); smsErr == nil {
			t.Error("accepted an SMS on the suspended route")
		}
		if n, _ := c.Counter(d.AID, 1); n != 0 {
			t.Errorf("consumed counter %d", n)
		}
		return res, err
	}
	runAgent(t, a, scp81.Message{Code: 200, Kind: scp81.RAM, NextURI: "/result", Body: encode(t, earlyStore(t))})
	checkDGI(t, c, 2)
}

// Cancel between two blocks. Losing the second block or replaying the
// first would both prevent the DGI from being committed.
type cancelAfterChecks struct {
	context.Context
	left   int
	cancel context.CancelFunc
}

func (c *cancelAfterChecks) Err() error {
	c.left--
	if c.left == 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestEarlyResponseMidResume(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	blocks, err := cmd.StoreDGIs([]cmd.DGI{{ID: 0x101, Data: []byte{2}}}, 3)
	if err != nil || len(blocks) != 2 {
		t.Fatal(err)
	}
	s := must(t)(script.New(script.Definite).EarlyResponse().APDU(blocks[0]).APDU(blocks[1]).Build())
	download(t, c, seal(t, header(appTAR, 1, 1), encode(t, s), k))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := c.Resume(&cancelAfterChecks{ctx, 3, cancel}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, ok := c.DGI(d.AID, 0x101); ok {
		t.Fatal("second block already executed")
	}
	if err := c.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkDGI(t, c, 2)
}

type cancelOnAck struct {
	net.Conn
	cancel context.CancelFunc
}

func (c cancelOnAck) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if bytes.HasPrefix(p[:n], []byte("HTTP/1.1 204")) {
		c.cancel()
	}
	return n, err
}

func TestEarlyResponseAgentResumeError(t *testing.T) {
	c := virtual(t, profile(t))
	a := cardAgent(t, c)
	body := encode(t, earlyStore(t))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, cancelOnAck{client, cancel}) }()
	err := scp81.Serve(t.Context(), server, scp81.Principal{Identity: "test"}, func(_ context.Context, _ scp81.Principal, req scp81.Message) (scp81.Message, error) {
		if req.URI == "/start" {
			return scp81.Message{Code: 200, Kind: scp81.RAM, Body: body, NextURI: "/result"}, nil
		}
		return scp81.Message{Code: 204}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("resume error: %v", err)
	}
	checkDGI(t, c, 1)
	runAgent(t, a)
	checkDGI(t, c, 2)
}

func TestEarlyResponseRejectedResult(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	a := cardAgent(t, c)
	body := encode(t, earlyStore(t))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, client) }()
	rejected := errors.New("result rejected")
	err := scp81.Serve(ctx, server, scp81.Principal{Identity: "test"}, func(_ context.Context, _ scp81.Principal, req scp81.Message) (scp81.Message, error) {
		if req.URI == "/start" {
			return scp81.Message{Code: 200, Kind: scp81.RAM, Body: body, NextURI: "/result"}, nil
		}
		return scp81.Message{}, rejected
	})
	if !errors.Is(err, rejected) || <-done == nil {
		t.Fatal("expected a failed result POST", err)
	}
	checkDGI(t, c, 1)
	packet := seal(t, header(appTAR, 1, 1), []byte{0xff}, secret(t, d.Keys[0]))
	if len(download(t, c, packet).Report) == 0 {
		t.Fatal("route still reserved after permanent rejection")
	}
	checkDGI(t, c, 1)
}

// TS 102 226 §§5.2.2, 5.3. Unknown templates and broken lengths have
// distinct error codes on both remote management routes.
func TestSMSTemplateErrorCodes(t *testing.T) {
	d := profile(t)
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	var n uint64
	for _, tar := range []aid.TAR{fileTAR, appTAR} {
		for _, tc := range []struct {
			body []byte
			code byte
		}{
			{[]byte{0xab, 0}, 1},
			{[]byte{0xaa, 1}, 2},
			{[]byte{0xaa}, 3},
		} {
			n++
			h := header(tar, n, 1)
			p := open(t, download(t, c, seal(t, h, tc.body, k)).Report, h, k)
			want := []byte{0xab, 6, 0x80, 1, 1, 0x90, 1, tc.code}
			if !p.Authenticated || p.Status != scp80.OK || !bytes.Equal(p.Data, want) {
				t.Errorf("TAR %x template %x: got %x, want %x", tar, tc.body, p.Data, want)
			}
		}
	}
}

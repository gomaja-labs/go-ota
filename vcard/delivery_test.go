package vcard_test

import (
	"bytes"
	"errors"
	"testing"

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
	"github.com/gomaja-labs/go-uicc/fs"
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
	s := must(t)(script.New(script.Definite).Immediate([]byte{1}).EarlyResponse().OnError([]byte{1}).APDU(apdu.Command{INS: 0xff}).Build())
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

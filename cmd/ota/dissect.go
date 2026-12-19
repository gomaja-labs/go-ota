package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/gomaja-labs/go-ota/push"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/scp81"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/smspp"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
)

func (o options) dissect(out io.Writer, kind string, packets [][]byte) error {
	encode := json.NewEncoder(out).Encode
	b := packets[0]
	switch kind {
	case "command", "por", "deliver", "submit", "ack", "error":
		var err error
		if bearer(kind) {
			b, err = extract(kind, packets)
			if err != nil {
				return err
			}
			if o.raw {
				return writeHex(out, b)
			}
		}
		response := kind != "command" && kind != "deliver"
		f, err := scp80.Inspect(b, response, o.binding)
		if err != nil {
			return err
		}
		m := map[string]any{"verified": false, "packet": hex.EncodeToString(b), "header_length": f.HeaderLength, "body_length": f.BodyLength, "response": response, "tar": fmt.Sprintf("%06X", f.TAR)}
		if !response {
			m["spi"] = fmt.Sprintf("%02X%02X", f.SPI[0], f.SPI[1])
			m["kic"] = fmt.Sprintf("%02X", f.KIc)
			m["kid"] = fmt.Sprintf("%02X", f.KID)
		}
		if bearer(kind) {
			m["segments"] = len(packets)
		}
		return encode(m)
	case "envelope":
		a, err := apdu.ParseCommand(b)
		if err != nil || a.CLA != 0x80 || a.INS != apdu.INSEnvelope || a.P1|a.P2 != 0 {
			return smspp.ErrSMS
		}
		envelope, err := cat.ParseEnvelope(a.Data)
		if err != nil {
			return err
		}
		sc, p, ok := envelope.SMS()
		if !ok {
			return smspp.ErrSMS
		}
		if _, err = smspp.ParseDeliver(p); err != nil {
			return err
		}
		return encode(map[string]any{"service_centre": hex.EncodeToString(sc), "tpdu": hex.EncodeToString(p)})
	case "ram", "rfm":
		s, err := script.Parse(b)
		if err != nil {
			return err
		}
		if kind == "ram" {
			if err = s.ValidateRAM(); err != nil {
				return err
			}
		}
		var commands []map[string]string
		for _, c := range s.Commands {
			m := map[string]string{"tag": fmt.Sprintf("%02X", c.Tag)}
			if c.Tag == script.CAPDU {
				a := c.APDU
				m["cla"], m["ins"], m["p1"], m["p2"] = fmt.Sprintf("%02X", a.CLA), fmt.Sprintf("%02X", a.INS), fmt.Sprintf("%02X", a.P1), fmt.Sprintf("%02X", a.P2)
				m["data"], m["le"] = hex.EncodeToString(a.Data), fmt.Sprint(a.Le)
				m["name"] = names[a.INS]
			} else {
				m["value"] = hex.EncodeToString(c.Value)
			}
			commands = append(commands, m)
		}
		return encode(map[string]any{"kind": kind, "format": []string{"compact", "definite", "indefinite"}[s.Format], "commands": commands})
	case "ram-response", "rfm-response":
		format, ok := map[string]script.Format{"compact": script.Compact, "definite": script.Definite, "indefinite": script.Indefinite}[o.format]
		if !ok {
			return errUsage
		}
		r, err := script.ParseResponse(format, b)
		if err != nil {
			return err
		}
		var replies []map[string]string
		for _, a := range r.APDUs {
			replies = append(replies, map[string]string{"sw": fmt.Sprintf("%04X", uint16(a.SW)), "data": hex.EncodeToString(a.Data)})
		}
		return encode(map[string]any{"format": o.format, "executed": r.Executed, "responses": replies, "failure": r.Failure})
	case "push":
		var profile push.CardProfile
		if o.v12 {
			profile.Version = push.AmendBv12
		}
		if len(b) > 0 && b[0] == 0x80 {
			a, err := push.ParseCommand(b)
			if err != nil {
				return err
			}
			return encode(map[string]any{"request": a.P2, "data": hex.EncodeToString(a.Data)})
		}
		trigger, err := push.Parse(b, profile)
		if err != nil {
			return err
		}
		return encode(trigger)
	case "scp81":
		profile := scp81.Profile{SGP02: o.sgp, LegacyRFMResponse: o.legacyMedia}
		m, err := profile.Parse(b)
		if err != nil {
			return err
		}
		typ := map[scp81.Kind]string{scp81.RAM: "ram", scp81.RFM: "rfm"}[m.Kind]
		return encode(map[string]any{"code": m.Code, "host": m.Host, "uri": m.URI, "from": m.From, "next_uri": m.NextURI, "target": m.Target.String(), "resume": m.Resume, "expect_continue": m.ExpectContinue, "script_status": m.ScriptStatus, "kind": typ, "chunked": m.Chunked, "body": hex.EncodeToString(m.Body)})
	default:
		return errUsage
	}
}

var names = map[byte]string{
	0xa4: "SELECT", 0xb0: "READ BINARY", 0xb2: "READ RECORD", 0xd6: "UPDATE BINARY", 0xdc: "UPDATE RECORD", 0xc0: "GET RESPONSE", 0xca: "GET DATA", 0xd8: "PUT KEY", 0xe2: "STORE DATA", 0xe4: "DELETE", 0xe6: "INSTALL", 0xe8: "LOAD", 0xec: "PUSH", 0xf0: "SET STATUS", 0xf2: "GET STATUS",
}

func extract(kind string, traces [][]byte) ([]byte, error) {
	if kind == "ack" || kind == "error" {
		p, err := smspp.ParseReport(traces[0], kind == "error")
		if err != nil {
			return nil, err
		}
		return smspp.ExtractPoRFromDeliverReport(p)
	}
	parse, assemble := smspp.ParseDeliver, smspp.ExtractCommand
	if kind == "submit" {
		parse, assemble = smspp.ParseSubmit, smspp.ExtractPoRFromSubmit
	}
	parts := make([]smspp.TPDU, len(traces))
	for i, x := range traces {
		p, err := parse(x)
		if err != nil {
			return nil, err
		}
		parts[i] = p
	}
	return assemble(parts)
}

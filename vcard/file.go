package vcard

import (
	"bytes"
	"context"
	"encoding/binary"

	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/fcp"
	"github.com/gomaja-labs/go-uicc/fs"
)

type terminalResponse struct {
	channel int
	parts   []apdu.Response
}

// TS 102 226 V19.0.0 §4 item 4, TS 102 221 V18.4.0 §12.1.1.
// Collect any continuation while the file card is still exclusively held.
// Only an intervening terminal APDU may discard it. Internal OTA commands
// on other channels must remain invisible to the terminal.
func (c *Card) terminalFile(ctx context.Context, a apdu.Command, pending *terminalResponse) (apdu.Response, error) {
	ch := apdu.Channel(a.CLA)
	if pending != nil && pending.channel == ch && a.CLA&0xfc == 0 && a.INS == apdu.INSGetResponse {
		if a.P1 != 0 || a.P2 != 0 {
			return status(apdu.SWBadParameters), nil
		}
		if len(a.Data) != 0 || a.Le == 0 {
			return status(apdu.SWWrongLength), nil
		}
		part := pending.parts[0]
		if a.Le != 256 && a.Le != len(part.Data) {
			c.pending = pending
			return status(0x6c00 | apdu.StatusWord(len(part.Data)&255)), nil
		}
		if len(pending.parts) > 1 {
			pending.parts = pending.parts[1:]
			c.pending = pending
		}
		return part, nil
	}
	r, err := c.files.Transmit(ctx, a)
	if err != nil || r.SW.SW1() != 0x61 {
		return r, err
	}
	p := &terminalResponse{channel: ch}
	get := apdu.Command{INS: apdu.INSGetResponse, Le: 256}
	for {
		part, err := c.sendFile(ctx, ch, get)
		if err != nil {
			return apdu.Response{}, err
		}
		p.parts = append(p.parts, part)
		if part.SW.SW1() != 0x61 {
			break
		}
	}
	c.pending = p
	return r, nil
}

// Implicit MF or ADF selection per TS 102 226 V19.0.0 §§7.2–3.
func (c *Card) selectRoute(ctx context.Context, r *route) (apdu.StatusWord, error) {
	resp, err := c.files.Transmit(ctx, apdu.OpenChannel())
	if err != nil || !resp.SW.Success() {
		return resp.SW, err
	}
	if len(resp.Data) != 1 || resp.Data[0] == 0 {
		return apdu.SWTechnical, nil
	}
	state := r.chain
	state.channel = int(resp.Data[0])
	if r.adf != "" {
		a, err := apdu.SelectAID(r.adf)
		if err != nil {
			return 0, err
		}
		a.P2, a.Le = 12, 0
		resp, err = c.sendFile(ctx, state.channel, a)
		if err != nil || !resp.SW.Success() {
			return resp.SW, err
		}
	}
	for _, a := range state.selections {
		resp, err = c.sendFile(ctx, state.channel, a)
		if err != nil || !resp.SW.Success() {
			return resp.SW, err
		}
	}
	return apdu.SWSuccess, nil
}

func (c *Card) sendFile(ctx context.Context, ch int, a apdu.Command) (apdu.Response, error) {
	cmd, err := a.WithChannel(ch)
	if err != nil {
		return apdu.Response{}, err
	}
	return c.files.Transmit(ctx, cmd)
}

// TS 102 226 V19.0.0 §§7.1–3. Application routes have no shared-MF grant.
// Normal FID lookup can also select the parent or one of its DFs (TS
// 102 221 V18.4.0 §11.1.1.2). At the application root, limit that search
// to this directory's children using a relative path.
func (c *Card) scopeSelect(ctx context.Context, r *route, a *apdu.Command) (apdu.StatusWord, error) {
	if a.P1 == 4 {
		return apdu.SWBadParameters, nil
	}
	if r.adf == "" {
		return apdu.SWSuccess, nil
	}
	var id fs.FID
	if len(a.Data) >= 2 {
		id = fs.FID(binary.BigEndian.Uint16(a.Data))
	}
	if a.P1 == 8 && id != fs.ADF || a.P1 == 0 && (id == fs.MF || len(a.Data) == 0) {
		return apdu.SWSecurity, nil
	}
	if a.P1 != 3 && (a.P1 != 0 || id == fs.ADF || len(a.Data) != 2) {
		return apdu.SWSuccess, nil
	}
	query := apdu.Status()
	query.Le = apdu.MaxLe
	resp, err := c.sendFile(ctx, r.chain.channel, query)
	if err != nil || !resp.SW.Success() {
		return resp.SW, err
	}
	df, err := fcp.Parse(resp.Data)
	if err != nil {
		return apdu.SWTechnical, err
	}
	if len(df.DFName) != 0 {
		if a.P1 == 3 {
			return apdu.SWSecurity, nil
		}
		a.P1 = 9
	}
	return apdu.SWSuccess, nil
}

func (c *Card) file(ctx context.Context, r *route, a apdu.Command, f script.Format) (apdu.Response, error) {
	if a.CLA != 0 {
		return status(apdu.SWClass), nil
	}
	all := (a.Le == 256 && !a.Extended) || a.Le == apdu.MaxLe
	switch a.INS {
	case apdu.INSSelect:
		if sw, err := c.scopeSelect(ctx, r, &a); err != nil || sw != apdu.SWSuccess {
			return status(sw), err
		}
		if a.P2 == 0 {
			a.P2 = 4
		}
		if all {
			a.Le = apdu.MaxLe
		}
		if f != script.Compact && a.Le == 0 && a.P2 == 4 {
			a.P2 = 12
		}
	case apdu.INSReadBinary:
		if all {
			a.Le = apdu.MaxLe
		}
	case apdu.INSReadRecord, apdu.INSUpdateRecord, apdu.INSUpdateBinary:
	case apdu.INSGetResponse:
		if f != script.Compact {
			return status(apdu.SWInstruction), nil
		}
	default:
		return status(apdu.SWInstruction), nil
	}
	st := r.chain
	out, err := c.sendFile(ctx, st.channel, a)
	if err != nil {
		return out, err
	}
	// Expanded scripts cannot issue GET RESPONSE. Report truncation
	// and terminate the script (TS 102 226 V19.0.0 §5.2.1.1).
	if f != script.Compact && out.SW.SW1() == 0x61 {
		out.SW = 0x62f1
	}
	if all && a.INS == apdu.INSReadBinary && out.SW == apdu.SWEndOfFile {
		out.SW = apdu.SWSuccess
	}
	if all && a.INS == apdu.INSReadRecord && out.SW.SW1() == 0x6c {
		a.Le = out.SW.Length()
		out, err = c.sendFile(ctx, st.channel, a)
		if err != nil {
			return out, err
		}
	}
	if st.persistent && out.SW.Success() {
		// Retain selectors, never replay a write on reset.
		switch {
		case a.INS == apdu.INSSelect:
			if a.P1 == 8 {
				st.selections = nil
			}
			a.P2, a.Le, a.Data = 12, 0, bytes.Clone(a.Data)
			st.selections = append(st.selections, a)
		case (a.INS == apdu.INSReadBinary || a.INS == apdu.INSUpdateBinary) && a.P1&128 != 0:
			st.selections = append(st.selections, apdu.Command{INS: apdu.INSReadBinary, P1: a.P1, Le: 1})
		case a.INS == apdu.INSReadRecord || a.INS == apdu.INSUpdateRecord:
			if a.INS == apdu.INSUpdateRecord {
				a.INS, a.Le, a.Data = apdu.INSReadRecord, len(a.Data), nil
			}
			st.selections = append(st.selections, a)
		}
	}
	return out, nil
}

package vcard

import (
	"bytes"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-ota/internal/tlv"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

// management implements the TS 102 226 V19.0.0 §8.2 command subset emitted
// by ram. Expanded scripts carry data inline. Compact scripts use the T=0
// GET RESPONSE procedure of §5.1.1.
func (c *Card) management(r *route, a apdu.Command, f script.Format) apdu.Response {
	st := r.chain
	pending := st.pending
	st.pending = nil
	var out apdu.Response
	if f == script.Compact && a.CLA == 0 && a.INS == apdu.INSGetResponse {
		if a.P1 != 0 || a.P2 != 0 || len(pending) == 0 {
			return status(apdu.SWConditions)
		}
		out = success(pending)
	} else {
		if a.CLA != 0x80 {
			return status(apdu.SWClass)
		}
		if len(a.Data) > 255 || a.Extended {
			return status(apdu.SWWrongLength)
		}
		if st.loading != nil && a.INS != 0xe8 || st.storeBlock != 0 && a.INS != 0xe2 {
			return status(apdu.SWConditions)
		}
		switch a.INS {
		case 0xe6:
			out = r.install(a)
		case 0xe8:
			out = r.load(a)
		case 0xe4:
			out = r.sd.remove(a)
		case 0xf0:
			out = r.sd.setStatus(a)
		case 0xf2:
			out = r.getStatus(a)
		case 0xe2:
			out = r.storeData(a)
		case 0xca:
			out = r.sd.inventory(a)
		case 0xd8:
			out = r.putKey(a)
		default:
			return status(apdu.SWInstruction)
		}
	}
	if a.Le == 0 && len(out.Data) != 0 {
		if f == script.Compact {
			st.pending = out.Data
			return status(0x6100 | apdu.StatusWord(byte(min(256, len(out.Data)))))
		}
		out.Data = nil
	} else if a.Le != 256 && len(out.Data) > a.Le {
		out.Data, out.SW = out.Data[:a.Le], 0x62f1
	}
	return out
}

// Object-only deletion must not orphan an installed instance
// (TS 102 226 V19.0.0 §8.2.1.1, GPCS v2.4 §11.2.2).
func (d *domain) remove(a apdu.Command) apdu.Response {
	if a.P1 != 0 || a.P2 != 0 && a.P2 != byte(cmd.Related) {
		return status(apdu.SWBadParameters)
	}
	tag, b, tail, ok := tlv.Take(a.Data)
	id := aid.AID(b)
	if !ok || tag != 0x4f || len(tail) != 0 || !id.Valid() {
		return status(apdu.SWBadData)
	}
	if id == d.id {
		return status(apdu.SWConditions)
	}
	if _, ok := d.entries[id]; !ok {
		return status(apdu.SWNotFound)
	}
	for key, e := range d.entries {
		if e.LoadFile == id {
			if a.P2 == 0 {
				return status(apdu.SWConditions)
			}
			delete(d.entries, key)
		}
	}
	delete(d.entries, id)
	return success([]byte{0})
}

// GPCS v2.4 §11.10.2. The lock flag preserves the underlying state.
func (d *domain) setStatus(a apdu.Command) apdu.Response {
	scope, state, id := cmd.Scope(a.P1), registry.State(a.P2), aid.AID(a.Data)
	if _, err := cmd.SetStatus(scope, state, id); err != nil {
		return status(apdu.SWBadParameters)
	}
	if scope == cmd.Issuer {
		id = d.id
	} else if scope != cmd.Applications || id == d.id {
		return status(apdu.SWBadParameters)
	}
	e, ok := d.entries[id]
	if !ok || !e.HasPrivileges {
		return status(apdu.SWNotFound)
	}
	if scope == cmd.Issuer {
		if e.State == registry.Terminated || state != registry.CardLocked && state != registry.Secured && state != registry.Terminated {
			return status(apdu.SWConditions)
		}
		e.State = state
	} else {
		switch state {
		case 0:
			e.State &^= registry.Locked
		case registry.Locked:
			e.State |= registry.Locked
		default:
			if e.State&registry.Locked != 0 || state < e.State {
				return status(apdu.SWConditions)
			}
			e.State = state
		}
	}
	d.entries[id] = e
	return success(nil)
}

// STORE DATA accepts DGI fragments in order. Only a complete, well-formed
// final sequence is applied (TS 102 226 V19.0.0 §8.2.1.8).
func (r *route) storeData(a apdu.Command) apdu.Response {
	st := r.chain
	if a.P1&0x7f != byte(cmd.FormatDGI) || st.storeBlock != int(a.P2) || len(a.Data) == 0 || a.P2 == 255 && a.P1&128 == 0 {
		return status(apdu.SWBadParameters)
	}
	st.store = append(st.store, a.Data...)
	st.storeBlock++
	if a.P1&128 == 0 {
		return success(nil)
	}
	values, err := cmd.ParseDGIs(st.store)
	st.store, st.storeBlock = nil, 0
	if err != nil {
		return status(apdu.SWBadData)
	}
	for _, value := range values {
		r.sd.data[value.ID] = bytes.Clone(value.Data)
	}
	return success(nil)
}

// DGI returns a copy of the value most recently stored for id.
func (c *Card) DGI(domain aid.AID, id uint16) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := c.domains[domain]; d != nil {
		data, found := d.data[id]
		return bytes.Clone(data), found
	}
	return nil, false
}

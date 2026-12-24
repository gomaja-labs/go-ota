package vcard

import (
	"bytes"
	"maps"
	"slices"
	"strings"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/bertlv"
)

type cursor struct {
	scope   byte
	search  []byte
	entries [][]byte
}

// Registry returns a snapshot in binary AID order.
func (c *Card) Registry(id aid.AID) []registry.Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	var entries []registry.Entry
	if d := c.domains[id]; d != nil {
		for _, k := range slices.Sorted(maps.Keys(d.entries)) {
			e := d.entries[k]
			e.Modules = slices.Clone(e.Modules)
			e.Version = bytes.Clone(e.Version)
			entries = append(entries, e)
		}
	}
	return entries
}

// GET STATUS returns E3 registry templates (GPCS v2.4 §11.4).
func (r *route) getStatus(a apdu.Command, budget int) apdu.Response {
	if a.P1 == 0 || a.P1&15 != 0 || a.P2 != 2 && a.P2 != 3 {
		return status(apdu.SWBadParameters)
	}
	scope := cmd.Scope(a.P1)
	if a.P2 == 2 {
		r.cursor = cursor{scope: a.P1, search: bytes.Clone(a.Data)}
		fields, err := bertlv.Parse(a.Data)
		if err != nil || len(fields) == 0 || fields[0].Tag != 0x4f || len(fields[0].Value) > 16 {
			return status(apdu.SWBadData)
		}
		var projection map[bertlv.Tag]bool
		criteria := fields[1:]
		if len(criteria) > 0 && criteria[len(criteria)-1].Tag == 0x5c {
			projection = tags(criteria[len(criteria)-1].Value)
			if len(projection) == 0 {
				return status(apdu.SWBadData)
			}
			criteria = criteria[:len(criteria)-1]
		}
		prefix := string(fields[0].Value)
		if scope == cmd.Issuer {
			// GPCS §11.4.2.1. P1=80 ignores search criteria and retains the tag list.
			prefix, criteria = "", nil
		}
		for _, k := range slices.Sorted(maps.Keys(r.sd.entries)) {
			e := r.sd.entries[k]
			if !strings.HasPrefix(string(k), prefix) {
				continue
			}
			switch {
			case k == r.sd.id:
				if scope&cmd.Issuer == 0 {
					continue
				}
			case e.HasPrivileges:
				if scope&cmd.Applications == 0 {
					continue
				}
			case scope&(cmd.LoadFiles|cmd.Modules) == 0:
				continue
			}
			wire, err := template(e, scope, criteria, projection)
			if err != nil {
				return status(apdu.SWBadData)
			}
			if wire != nil {
				r.cursor.entries = append(r.cursor.entries, wire)
			}
		}
	} else if r.cursor.scope != a.P1 || !bytes.Equal(a.Data, r.cursor.search) {
		return status(apdu.SWConditions)
	}
	if len(r.cursor.entries) == 0 {
		return status(apdu.SWNotFound)
	}
	budget = min(budget, apdu.MaxLe)
	var out []byte
	for len(r.cursor.entries) != 0 {
		x := r.cursor.entries[0]
		// Always consume the first entry. The script truncates it with 62F1
		// if necessary, avoiding an empty 6310 page (GPCS §11.4.3.2).
		if len(out) != 0 && len(out)+len(x) > budget {
			return apdu.Response{SW: 0x6310, Data: out}
		}
		out = append(out, x...)
		r.cursor.entries = r.cursor.entries[1:]
	}
	r.cursor = cursor{}
	return success(out)
}

func tags(data []byte) map[bertlv.Tag]bool {
	out := make(map[bertlv.Tag]bool)
	for len(data) > 0 {
		n := 1
		if data[0]&31 == 31 {
			for n < len(data) && data[n]&128 != 0 {
				n++
			}
			n++
		}
		if n > len(data) || n > 4 {
			return nil
		}
		var t bertlv.Tag
		for _, b := range data[:n] {
			t = t<<8 | bertlv.Tag(b)
		}
		out[t] = true
		data = data[n:]
	}
	return out
}

func template(e registry.Entry, scope cmd.Scope, criteria []bertlv.TLV, projection map[bertlv.Tag]bool) ([]byte, error) {
	fields := []bertlv.TLV{{Tag: 0x4f, Value: e.AID.Bytes()}, {Tag: 0x9f70, Value: []byte{byte(e.State)}}}
	// TS 102 226 V19.0.0 §§8.2.1.6.0–1 require EA even for load files.
	scp := bertlv.TLV{Tag: 0xea}
	if e.HasPrivileges {
		priv, err := e.Privileges.MarshalBinary()
		if err != nil {
			return nil, err
		}
		fields = append(fields, bertlv.TLV{Tag: 0xc5, Value: priv})
		scp.Children = []bertlv.TLV{{Tag: 0x80}}
	}
	fields = append(fields, scp)
	if e.SecurityDomain != "" {
		fields = append(fields, bertlv.TLV{Tag: 0xcc, Value: e.SecurityDomain.Bytes()})
	}
	if e.LoadFile != "" {
		fields = append(fields, bertlv.TLV{Tag: 0xc4, Value: e.LoadFile.Bytes()})
	}
	if len(e.Version) != 0 {
		fields = append(fields, bertlv.TLV{Tag: 0xce, Value: e.Version})
	}
	if scope&cmd.Modules != 0 {
		for _, id := range e.Modules {
			fields = append(fields, bertlv.TLV{Tag: 0x84, Value: id.Bytes()})
		}
	}
	for _, want := range criteria {
		// GPCS v2.3.1 §11.4.2.3, table 11-35. Ignore unsupported
		// search criteria. A supported field absent from this particular
		// entry is still a non-match. Apply projection only after matching.
		switch want.Tag {
		case 0x4f, 0x5c, 0x9f70, 0xc5, 0xcc, 0xc4, 0xce, 0x84:
		default:
			continue
		}
		if !slices.ContainsFunc(fields, func(x bertlv.TLV) bool { return x.Tag == want.Tag && bytes.Equal(x.Value, want.Value) }) {
			return nil, nil
		}
	}
	if projection != nil {
		fields = slices.DeleteFunc(fields, func(x bertlv.TLV) bool { return !projection[x.Tag] })
	}
	return (bertlv.TLV{Tag: 0xe3, Children: fields}).MarshalBinary()
}

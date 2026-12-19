package vcard

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-gp-card/uicccfg"
	"github.com/gomaja-labs/go-ota/internal/tlv"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

type loadState struct {
	id     aid.AID
	digest [sha256.Size]byte
	next   int
	blocks []byte
}

func fields(data []byte, n int) ([][]byte, bool) {
	out := make([][]byte, n)
	for i := range out {
		size, body, ok := tlv.Length(data)
		if !ok || size > len(body) {
			return nil, false
		}
		out[i], data = body[:size:size], body[size:]
	}
	return out, len(data) == 0
}

// TS 102 226 V19.0.0 §8.2.1.3, GPCS v2.4 §11.5.2.3. Only the
// local domain can own an executable load file in this profile.
func (r *route) install(a apdu.Command) apdu.Response {
	d := r.sd
	if a.P2 != 0 {
		return status(apdu.SWBadParameters)
	}
	switch a.P1 {
	case 2:
		v, ok := fields(a.Data, 5)
		if !ok || !aid.AID(v[0]).Valid() || len(v[1]) != 0 && aid.AID(v[1]) != d.id || len(v[2]) != sha256.Size || len(v[4]) != 0 {
			return status(apdu.SWBadData)
		}
		if _, err := uicccfg.ParseLoad(v[3]); err != nil {
			return status(apdu.SWBadData)
		}
		id := aid.AID(v[0])
		if _, exists := d.entries[id]; exists || r.chain.loading != nil {
			return status(apdu.SWConditions)
		}
		r.chain.loading = &loadState{id: id, digest: [sha256.Size]byte(v[2])}
	case 0x0c:
		v, ok := fields(a.Data, 6)
		if !ok || !aid.AID(v[2]).Valid() || len(v[5]) != 0 {
			return status(apdu.SWBadData)
		}
		file, module, instance := aid.AID(v[0]), aid.AID(v[1]), aid.AID(v[2])
		e, found := d.entries[file]
		if !found || e.State != registry.Loaded || !slices.Contains(e.Modules, module) {
			return status(apdu.SWNotFound)
		}
		if _, exists := d.entries[instance]; exists {
			return status(apdu.SWConditions)
		}
		priv, err := registry.ParsePrivileges(v[3])
		if err != nil {
			return status(apdu.SWBadData)
		}
		if _, err = uicccfg.Parse(v[4]); err != nil {
			return status(apdu.SWBadData)
		}
		d.entries[instance] = registry.Entry{AID: instance, State: registry.Selectable, HasState: true, Privileges: priv, HasPrivileges: true, SecurityDomain: d.id, LoadFile: file}
	default:
		return status(apdu.SWBadParameters)
	}
	return success([]byte{0})
}

// LOAD accumulates numbered fragments of C4. No entry becomes visible
// before checking the last block and unwrapped LFDB digest (GPCS v2.4
// §11.6.2 and Annex C.2).
func (r *route) load(a apdu.Command) apdu.Response {
	l := r.chain.loading
	if l == nil || l.next != int(a.P2) {
		return status(apdu.SWConditions)
	}
	if len(a.Data) == 0 || a.P1 != 0 && a.P1 != 0x80 || a.P2 == 255 && a.P1 == 0 {
		return status(apdu.SWBadParameters)
	}
	l.blocks = append(l.blocks, a.Data...)
	l.next++
	if a.P1 == 0 {
		return success([]byte{0})
	}
	r.chain.loading = nil
	tag, image, tail, ok := tlv.Take(l.blocks)
	if !ok || tag != 0xc4 || len(tail) != 0 || sha256.Sum256(image) != l.digest {
		return status(apdu.SWBadData)
	}
	e, ok := loadEntry(image, l.id)
	if !ok {
		return status(apdu.SWBadData)
	}
	if _, exists := r.sd.entries[l.id]; exists {
		return status(apdu.SWConditions)
	}
	e.SecurityDomain = r.sd.id
	r.sd.entries[l.id] = e
	return success([]byte{0})
}

// loadEntry checks the on-card component framing and extracts executable
// modules. The LFDB omits the archive's Descriptor and Debug components.
// See Java Card VM Specification 3.2 §§6.3–6.6 and GPCS v2.4 Annex A.1.
func loadEntry(data []byte, id aid.AID) (registry.Entry, bool) {
	var empty registry.Entry
	if len(data) < 13 || data[0] != 1 || binary.BigEndian.Uint32(data[3:7]) != 0xdecaffed || data[8] != 2 || data[7] < 1 || data[7] > 3 || data[9]&0xf0 != 0 {
		return empty, false
	}
	minor, flags := data[7], data[9]
	extended := flags&8 != 0
	if extended && minor < 3 {
		return empty, false
	}
	width := func(t byte) int {
		if t == 13 || extended && (t == 7 || t == 9 || t == 11 || t == 12) {
			return 4
		}
		return 2
	}
	takeSize := func(b []byte, t byte) (int, []byte) {
		n := width(t)
		if len(b) < n || n == 4 && binary.BigEndian.Uint16(b) != 0 {
			return -1, nil
		}
		return int(binary.BigEndian.Uint16(b[n-2 : n])), b[n:]
	}
	var components [14][]byte
	for _, tag := range []byte{1, 2, 4, 3, 6, 7, 8, 10, 5, 9, 13} {
		if len(data) == 0 || data[0] != tag {
			if tag != 3 && tag != 10 && tag != 13 {
				return empty, false
			}
			continue
		}
		n, body := takeSize(data[1:], tag)
		if n < 1 || n > len(body) {
			return empty, false
		}
		components[tag], data = body[:n], body[n:]
	}
	header, dir, apps := components[1], components[2], components[3]
	if len(data) != 0 || len(header) < 10+len(id) || int(header[9]) != len(id) || !bytes.Equal(header[10:10+len(id)], id.Bytes()) || len(apps) == 0 || flags&4 == 0 || flags&2 != 0 != (len(components[10]) != 0) {
		return empty, false
	}
	for t := byte(1); t <= 10+minor; t++ {
		n, rest := takeSize(dir, t)
		if n < 0 || t != 11 && t != 12 && n != len(components[t]) {
			return empty, false
		}
		dir = rest
	}
	if len(dir) < 9 || dir[7] != apps[0] || apps[0] == 0 {
		return empty, false
	}
	e := registry.Entry{AID: id, HasState: true, State: registry.Loaded, Version: []byte{header[8], header[7]}}
	offset := 2
	if extended {
		offset++
	}
	count := apps[0]
	apps = apps[1:]
	for range count {
		if len(apps) == 0 || 1+int(apps[0])+offset > len(apps) {
			return empty, false
		}
		n := 1 + int(apps[0])
		module, err := aid.Parse(apps[1:n])
		if err != nil || module.RID() != id.RID() || slices.Contains(e.Modules, module) {
			return empty, false
		}
		e.Modules = append(e.Modules, module)
		apps = apps[n+offset:]
	}
	return e, len(apps) == 0
}

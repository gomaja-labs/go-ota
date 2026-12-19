package vcard

import (
	"maps"
	"slices"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-ota/internal/tlv"
	"github.com/gomaja-labs/go-uicc/apdu"
)

// GET DATA E0 enumerates identifiers and sizes without disclosing keys.
// GPCS v2.4 §11.3.2 and §11.1.7.
func (d *domain) inventory(a apdu.Command) apdu.Response {
	if a.P1 != 0 || a.P2 != 0xe0 || len(a.Data) != 0 {
		return status(apdu.SWNotFound)
	}
	var out []byte
	for _, v := range slices.Sorted(maps.Keys(d.keys)) {
		for _, k := range d.keys[v].keys.Keys {
			out = tlv.Append(out, 0xc0, []byte{k.ID(), v, byte(k.Type()), byte(k.Len())})
		}
	}
	return success(tlv.Append(nil, 0xe0, out))
}

// PUT KEY accepts one complete three-key AES set. Verify all KCVs and
// component sizes before publishing any change. TS 102 226 V19.0.0
// §§8.2.1.5.0–1, GPCS v2.4 §11.8.2.3.3, Amendment B v1.1.3 §3.3.2.
func (r *route) putKey(a apdu.Command) apdu.Response {
	if a.P1 > 15 || a.P2 != 0x81 || len(a.Data) < 2 {
		return status(apdu.SWBadParameters)
	}
	d := r.sd
	version := a.Data[0]
	old := d.keys[a.P1]
	if version < 1 || version > 15 || a.P1 != 0 && old == nil || d.keys[version] != nil && version != a.P1 {
		return status(apdu.SWConditions)
	}
	var dek keyset.DEK
	if r.chain.kvn == 0 {
		if d.tlsDEK == nil {
			return status(apdu.SWSecurity)
		}
		dek = *d.tlsDEK
	} else {
		src := d.keys[r.chain.kvn]
		if old != nil {
			src = old
		}
		if src == nil {
			return status(apdu.SWSecurity)
		}
		dek = keyset.DEK{Mode: keyset.Remote, Version: src.keys.Version, Key: src.keys.Keys[2]}
	}
	next := &slot{keys: keyset.KeySet{Version: keyset.KeyVersionNumber(version)}}
	installed := false
	defer func() {
		if !installed {
			next.keys.Zero()
		}
	}()
	b := a.Data[1:]
	response := []byte{version}
	for id := byte(1); id <= 3; id++ {
		tag, value, tail, ok := tlv.Take(b)
		if !ok || tag != byte(keyset.AES) || len(value) < 2 || len(tail) < 4 || tail[0] != 3 {
			return status(apdu.SWBadData)
		}
		n := int(value[0])
		if n != 16 && n != 24 && n != 32 || n > dek.Key.Len() || old != nil && old.keys.Keys[id-1].Len() != n {
			return status(apdu.SWBadData)
		}
		if id == 2 {
			next.macLength = int(value[len(value)-1])
			if next.macLength != 4 && next.macLength != 8 {
				return status(apdu.SWBadData)
			}
			value = value[:len(value)-1]
		}
		k, err := dek.Unwrap(id, keyset.AES, n, value[1:], keyset.KCV(tail[1:4]))
		if err != nil {
			return status(apdu.SWBadData)
		}
		next.keys.Keys = append(next.keys.Keys, k)
		response = append(response, tail[1:4]...)
		b = tail[4:]
	}
	if len(b) != 0 {
		return status(apdu.SWBadData)
	}
	if old != nil {
		// Removing keys never removes the domain's counter for that KVN.
		// A later ADD of the same version resumes at the old high-water mark.
		delete(d.keys, a.P1)
		old.keys.Zero()
	}
	d.keys[version] = next
	installed = true
	return success(response)
}

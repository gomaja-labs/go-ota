// Package ram compiles GlobalPlatform card management operations into
// remote scripts per ETSI TS 102 226 V19.0.0 §8. The caller supplies the
// transport protection separately.
package ram

import (
	"errors"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

var ErrBudget = errors.New("ram: script budget too small for command")

func single(c apdu.Command, err error) (script.Script, error) {
	if err != nil {
		return script.Script{}, err
	}
	return script.New(script.Definite).APDU(c).Build()
}

// Delete removes an object, optionally with its related applications (§8.2.1.1).
func Delete(id aid.AID, related bool) (script.Script, error) {
	return single(cmd.DeletePackage(id, related))
}
func SetStatus(scope cmd.Scope, state registry.State, id aid.AID) (script.Script, error) {
	return single(cmd.SetStatus(scope, state, id))
}
func GetStatus(query cmd.StatusQuery) (script.Script, error) { return single(cmd.GetStatus(query)) }
func GetKeyInfo() (script.Script, error)                     { return single(cmd.GetDataKeyInfo(), nil) }

// PutKeySetAdd creates a fresh set wrapped by the command KVN's DEK
// (TS 102 226 V19.0.0 §§8.2.1.5.0–1). It never replaces an existing set.
func PutKeySetAdd(r cmd.PutKeyRequest) (script.Script, error) {
	if r.Replace != 0 {
		return script.Script{}, keyset.ErrInvalidKey
	}
	return put(r)
}

// PutKeySetReplace replaces the set identified by Replace, using its own
// DEK. The receipt must still be verified with the original packet keys.
func PutKeySetReplace(r cmd.PutKeyRequest) (script.Script, error) {
	if r.Replace.Protocol() != keyset.SCP80 {
		return script.Script{}, keyset.ErrInvalidKey
	}
	return put(r)
}

func put(r cmd.PutKeyRequest) (script.Script, error) {
	if r.Keys.Version.Protocol() != keyset.SCP80 || len(r.Keys.Keys) != 3 || r.AddToExisting || r.Standalone || r.AllowChaining {
		return script.Script{}, keyset.ErrInvalidKey
	}
	if r.DEK.Mode != keyset.Remote && r.DEK.Mode != keyset.TLSKeySet {
		return script.Script{}, keyset.ErrDEK
	}
	for i, k := range r.Keys.Keys {
		if k.ID() != byte(i+1) || k.Type() != keyset.AES {
			return script.Script{}, keyset.ErrInvalidKey
		}
		if r.DEK.Key.Type() != keyset.AES || r.DEK.Key.Len() < k.Len() {
			return script.Script{}, keyset.ErrDEK
		}
	}
	if r.MACLength == 0 {
		r.MACLength = 8
	}
	return single(cmd.PutKey(r))
}

// StoreData encodes a DGI sequence, including fragmentation and block
// numbers (TS 102 226 V19.0.0 §8.2.1.8). The optional script budget
// defaults to 65535 octets.
func StoreData(values []cmd.DGI, budget ...int) ([]script.Script, error) {
	maxBytes := 65535
	if len(budget) > 1 {
		return nil, ErrBudget
	}
	if len(budget) == 1 {
		maxBytes = budget[0]
	}
	commands, err := cmd.StoreDGIs(values, 255)
	if err != nil {
		return nil, err
	}
	if len(commands) > 1 {
		commands, err = fitStoreData(values, commands, maxBytes)
		if err != nil {
			return nil, err
		}
	}
	scripts, err := pack(script.Definite, commands, maxBytes)
	if !errors.Is(err, ErrBudget) {
		return scripts, err
	}
	limit := blockLimit(script.Definite, maxBytes, false)
	if limit < 1 {
		return nil, ErrBudget
	}
	commands, err = cmd.StoreDGIs(values, limit)
	if err != nil {
		return nil, err
	}
	return pack(script.Definite, commands, maxBytes)
}

// ETSI TS 101 220 V19.1.0 §7.1.2. With a five-byte short APDU header
// the three BER length forms fit 122, 250 and 255 data bytes, costing
// 7, 8 and 9 bytes of framing respectively. Keep the usual full blocks
// unless a different split can avoid chaining.
func fitStoreData(values []cmd.DGI, full []apdu.Command, budget int) ([]apdu.Command, error) {
	size, body := 0, 0
	for _, a := range full {
		size += len(a.Data)
		body += objectSize(5 + len(a.Data))
	}
	if objectSize(body) <= budget || objectSize(size+7*len(full)) > budget {
		return full, nil
	}

	// A block boundary may fall inside a value, never inside its DGI
	// identifier or length. Record how far to back up at each such cut.
	data := make([]byte, 0, size)
	back := make([]byte, size+1)
	for _, v := range values {
		b, err := v.MarshalBinary()
		if err != nil {
			return nil, err
		}
		for i := 1; i < len(b)-len(v.Data); i++ {
			back[len(data)+i] = byte(i)
		}
		data = append(data, b...)
	}

	// For each block count and framing cost only the furthest legal cut
	// matters. A later start can reach at least as far with the same cap.
	// Index rows by the extra length octets above seven per command.
	type cut struct {
		end  int
		prev *cut
	}
	row := []cut{{}}
	for n := 1; n <= 256 && objectSize(size+7*n) <= budget; n++ {
		next := make([]cut, 2*n+1)
		// Prefer fuller leading blocks when two splits cost the same.
		for j := len(row) - 1; j >= 0; j-- {
			if n > 1 && row[j].end == 0 {
				continue
			}
			for extra, limit := range [...]int{122, 250, 255} {
				end := min(size, row[j].end+limit)
				end -= int(back[end])
				if end > next[j+extra].end {
					next[j+extra] = cut{end, &row[j]}
				}
			}
		}
		for extra, last := range next {
			if last.end != size || objectSize(size+7*n+extra) > budget {
				continue
			}
			out := make([]apdu.Command, n)
			for i := n - 1; i >= 0; i-- {
				a, err := cmd.StoreData(cmd.StoreBlock{
					Number: byte(i), Last: i == n-1, Format: cmd.FormatDGI,
					Data: data[last.prev.end:last.end],
				})
				if err != nil {
					return nil, err
				}
				out[i] = a
				last = *last.prev
			}
			return out, nil
		}
		row = next
	}
	return full, nil
}

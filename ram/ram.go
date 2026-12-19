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
	limit := blockLimit(script.Definite, maxBytes, false)
	if limit < 1 {
		return nil, ErrBudget
	}
	commands, err := cmd.StoreDGIs(values, limit)
	if err != nil {
		return nil, err
	}
	return pack(script.Definite, commands, maxBytes)
}

package ram

import (
	"slices"

	"github.com/gomaja-labs/go-gp-card/cap"
	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-gp-card/uicccfg"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

// InstallParams selects the target applet. When the CAP has just one
// applet its AID is the default Module. Instance defaults to Module.
type InstallParams struct {
	Domain, Module, Instance aid.AID
	Privileges               registry.Privileges
	Load, Install            uicccfg.Parameters
	// The default is expanded definite length. Compact uses one T=0
	// command and its GET RESPONSE per script. Choose only one format.
	Compact, Indefinite bool
}

// LoadAndInstall generates INSTALL [for load], numbered C4 LOAD blocks
// and INSTALL [for install and make selectable]. The budget is the complete
// script length after framing but before transport security. See TS 102 226
// V19.0.0 §§8.2.1.3–4 and GlobalPlatform Card Specification v2.4 §§11.5–6.
func LoadAndInstall(capBytes []byte, p InstallParams, maxScriptBytes int) ([]script.Script, error) {
	if p.Compact && p.Indefinite {
		return nil, cmd.ErrParameters
	}
	file, err := cap.Parse(capBytes)
	if err != nil {
		return nil, err
	}
	if p.Module == "" && len(file.Applets) == 1 {
		p.Module = file.Applets[0].AID
	}
	if !slices.ContainsFunc(file.Applets, func(a cap.AppletInfo) bool { return a.AID == p.Module }) {
		return nil, cmd.ErrParameters
	}
	if p.Instance == "" {
		p.Instance = p.Module
	}
	hash := file.LFDBHash()
	begin, err := cmd.InstallForLoad(cmd.LoadRequest{LoadFile: file.AID, Domain: p.Domain, Hash: hash[:], Parameters: p.Load})
	if err != nil {
		return nil, err
	}
	end, err := cmd.InstallForInstallAndMakeSelectable(cmd.InstallRequest{LoadFile: file.AID, Module: p.Module, Instance: p.Instance, Privileges: p.Privileges, Parameters: p.Install})
	if err != nil {
		return nil, err
	}
	f := script.Definite
	if p.Compact {
		f = script.Compact
	} else if p.Indefinite {
		f = script.Indefinite
	}
	limit := blockLimit(f, maxScriptBytes, true)
	if limit < 1 {
		return nil, ErrBudget
	}
	blocks, err := file.Blocks(limit)
	if err != nil {
		return nil, err
	}
	commands := []apdu.Command{begin}
	for _, b := range blocks {
		a, err := cmd.Load(b.Number, b.Last, b.Data)
		if err != nil {
			return nil, err
		}
		commands = append(commands, a)
	}
	return pack(f, append(commands, end), maxScriptBytes)
}

// Measure the actual BER and APDU overhead. Both length fields can
// change size at the boundary, and LOAD includes Le whereas STORE may not.
func blockLimit(f script.Format, budget int, load bool) int {
	lo, hi := 0, 256
	for lo+1 < hi {
		n := (lo + hi) / 2
		c := apdu.Command{CLA: 0x80, INS: 0xe2, Data: make([]byte, n)}
		if load {
			c.INS, c.Le = 0xe8, 256
		}
		builder := script.New(f)
		if f != script.Compact {
			builder.Chain(script.More)
		}
		b, err := builder.APDU(c).Bytes()
		if err == nil && len(b) <= budget {
			lo = n
		} else {
			hi = n
		}
	}
	return lo
}

func makeScript(f script.Format, chain byte, commands []apdu.Command) script.Script {
	s := script.Script{Format: f}
	if chain != 0 {
		s.Commands = append(s.Commands, script.Command{Tag: script.Chaining, Value: []byte{chain}})
	}
	for _, a := range commands {
		s.Commands = append(s.Commands, script.Command{Tag: script.CAPDU, APDU: a})
	}
	return s
}

func pack(f script.Format, commands []apdu.Command, budget int) ([]script.Script, error) {
	if f == script.Compact {
		// TS 102 226 V19.0.0 §§5.1.1 and 8.2.1.4. GET RESPONSE
		// ends each script. No chaining TLV is used for compact RAM.
		scripts := make([]script.Script, 0, len(commands))
		for _, a := range commands {
			b, err := script.New(f).APDU(a).Bytes()
			if err != nil {
				return nil, err
			}
			if len(b) > budget {
				return nil, ErrBudget
			}
			s, err := script.Parse(b)
			if err != nil {
				return nil, err
			}
			scripts = append(scripts, s)
		}
		return scripts, nil
	}
	s := makeScript(f, 0, commands)
	b, err := s.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if len(b) <= budget {
		return []script.Script{s}, nil
	}
	var scripts []script.Script
	for len(commands) > 0 {
		n := 0
		for n < len(commands) {
			b, err := makeScript(f, script.More, commands[:n+1]).MarshalBinary()
			if err != nil {
				return nil, err
			}
			if len(b) > budget {
				break
			}
			n++
		}
		if n == 0 {
			return nil, ErrBudget
		}
		chain := script.More
		if len(scripts) == 0 {
			chain = script.First
		} else if n == len(commands) {
			chain = script.Last
		}
		scripts = append(scripts, makeScript(f, chain, commands[:n]))
		commands = commands[n:]
	}
	return scripts, nil
}

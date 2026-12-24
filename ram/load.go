package ram

import (
	"slices"

	"github.com/gomaja-labs/go-gp-card/cap"
	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-gp-card/uicccfg"
	"github.com/gomaja-labs/go-ota/internal/tlv"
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

// TS 102 226 §§5.1.1, 5.2.1, 8.2.1.4, 8.2.1.8. A short block has
// a five-octet header. LOAD adds Le, or GET RESPONSE in compact mode.
func blockLimit(f script.Format, budget int, load bool) int {
	lo, hi := 0, 256
	for lo+1 < hi {
		n := (lo + hi) / 2
		size := 5 + n
		if load {
			if f == script.Compact {
				size += 5
			} else {
				size++
			}
		}
		if f != script.Compact {
			size = expandedSize(f, 3+objectSize(size))
		}
		if size <= budget {
			lo = n
		} else {
			hi = n
		}
	}
	return lo
}

func makeScript(f script.Format, chain byte, commands []apdu.Command) script.Script {
	s := script.Script{Format: f, Commands: make([]script.Command, 0, len(commands)+1)}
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
	// TS 102 226 V19.0.0 §§5.2.1, 5.2.1.4. Try the entire body
	// before reserving the three octets of a chaining object. The only
	// other objects emitted by makeScript are channel-zero C-APDUs.
	if f != script.Definite && f != script.Indefinite {
		return nil, script.ErrScript
	}
	sizes := make([]int, len(commands))
	total := 0
	for i, a := range commands {
		if apdu.Channel(a.CLA) != 0 {
			return nil, script.ErrScript
		}
		n, err := commandSize(a)
		if err != nil {
			return nil, err
		}
		sizes[i] = n
		total += n
	}
	chained := expandedSize(f, total) > budget || total > tlv.Max || len(commands) > script.MaxObjects
	var scripts []script.Script
	for start := 0; start < len(commands); {
		end := len(commands)
		var chain byte
		if chained {
			body := 3
			end = start
			for end < len(commands) && end-start < script.MaxObjects-1 &&
				body+sizes[end] <= tlv.Max && expandedSize(f, body+sizes[end]) <= budget {
				body += sizes[end]
				end++
			}
			if end == start {
				return nil, ErrBudget
			}
			chain = script.More
			if start == 0 {
				chain = script.First
			} else if end == len(commands) {
				chain = script.Last
			}
		}
		scripts = append(scripts, makeScript(f, chain, commands[start:end]))
		start = end
	}
	return scripts, nil
}

// Use the codec's minimal length encoding (ETSI TS 101 220 V19.1.0 §7.1.2)
// for both the C-APDU object and the enclosing definite script.
func objectSize(n int) int {
	var length [4]byte
	return 1 + len(tlv.AppendLength(length[:0], n)) + n
}

func expandedSize(f script.Format, body int) int {
	if f == script.Indefinite {
		return body + 4 // AE 80 ... 00 00
	}
	return objectSize(body)
}

// Case includes automatic promotion to extended Lc and Le.
func commandSize(a apdu.Command) (int, error) {
	switch a.Case() {
	case apdu.Case1:
		return objectSize(4), nil
	case apdu.Case2S, apdu.Case3S:
		return objectSize(5 + len(a.Data)), nil
	case apdu.Case4S:
		return objectSize(6 + len(a.Data)), nil
	case apdu.Case2E, apdu.Case3E:
		return objectSize(7 + len(a.Data)), nil
	case apdu.Case4E:
		return objectSize(9 + len(a.Data)), nil
	default:
		return 0, apdu.ErrLength
	}
}

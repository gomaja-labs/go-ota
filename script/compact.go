package script

import "github.com/gomaja-labs/go-uicc/apdu"

// A compact case 2 TPDU must be last (TS 102 226 V19.0.0 §5.1.1).
// GET DATA supports cases 2 and 4 (table 8.1). 80 F2 may be STATUS
// (TS 102 221 V18.4.0 §11.1.2) or GET STATUS (§8.2.1.6 of TS 102 226).
// For these instructions P3 denotes Le only in a final five-octet TPDU.
func compactRead(b []byte) bool {
	switch b[1] {
	case 0xca:
		return len(b) == 5
	case 0xf2:
		return b[0] != 0x80 || len(b) == 5
	case 0xb0, 0xb2, 0xc0, 0x84:
		return true
	}
	return false
}

func compact(commands []Command) ([]byte, error) {
	var b []byte
	count := len(commands)
	for i, c := range commands {
		a := c.APDU
		if c.Tag != CAPDU || len(c.Value) != 0 || a.Extended || a.Le < 0 || a.Le > 256 || len(a.Data) > 255 || apdu.Channel(a.CLA) != 0 || a.Le != 0 && i != len(commands)-1 {
			return nil, ErrScript
		}
		read := len(a.Data) == 0 && a.Le > 0
		p3 := byte(len(a.Data))
		if read {
			p3 = byte(a.Le)
		}
		b = append(b, a.CLA, a.INS, a.P1, a.P2, p3)
		b = append(b, a.Data...)
		if a.Le > 0 && !read {
			// 3GPP TS 31.116 V19.0.0 §5.1 requires A0 for SIM. Other
			// profiles use 00 (ETSI TS 102 226 V19.0.0 §5.1.1).
			var cla byte
			if a.CLA == 0xa0 {
				cla = 0xa0
			}
			b = append(b, cla, apdu.INSGetResponse, 0, 0, byte(a.Le))
			count++
		}
	}
	if count > 255 {
		return nil, ErrScript
	}
	return b, nil
}

func parseCompact(b []byte) (Script, error) {
	s := Script{Format: Compact}
	for len(b) > 0 {
		if len(s.Commands) == 255 || len(b) < 5 || apdu.Channel(b[0]) != 0 {
			return Script{}, ErrScript
		}
		read := compactRead(b)
		n := 5 + int(b[4])
		if read {
			if len(b) != 5 {
				return Script{}, ErrScript
			}
			n = 5
		}
		if n > len(b) {
			return Script{}, ErrScript
		}
		size := n
		if !read && size == 5 {
			size = 4
		}
		a, err := apdu.ParseCommand(b[:size])
		if err != nil {
			return Script{}, err
		}
		s.Commands = append(s.Commands, Command{Tag: CAPDU, APDU: a})
		b = b[n:]
	}
	return s, nil
}

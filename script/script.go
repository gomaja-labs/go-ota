// Package script encodes compact and expanded Remote APDU scripts per
// ETSI TS 102 226 V19.0.0 §5 and 3GPP TS 31.116 V19.0.0 §§4–6.
package script

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/gomaja-labs/go-ota/internal/tlv"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
)

// Format selects both command and response coding.
type Format byte

const (
	Compact Format = iota
	Definite
	Indefinite
)

// ETSI TS 101 220 V19.1.0 tables 7.18–20.
const (
	CAPDU           byte = 0x22
	RAPDU           byte = 0x23
	Count           byte = 0x80
	ImmediateAction byte = 0x81
	ErrorAction     byte = 0x82
	Chaining        byte = 0x83
	BadFormat       byte = 0x90
	MaxObjects           = 65535
)

// TS 102 226 V19.0.0 §§5.2.1.2, 5.2.1.4.
const (
	ProactiveSessionIndication byte = 0x81
	EarlyResponse              byte = 0x82
	First                      byte = 1
	FirstPersistent            byte = 0x11 // RFM only, survives a reset
	More                       byte = 2
	Last                       byte = 3
)

var ErrScript = errors.New("script: invalid remote APDU script")

// FormatError identifies a malformed command object. Index starts at one
// and includes the failing object (TS 102 226 V19.0.0 §5.2.2 table 5.12).
type FormatError struct {
	Index int
	Code  byte
}

func (e *FormatError) Error() string {
	return fmt.Sprintf("script: bad format %02x at object %d", e.Code, e.Index)
}
func (e *FormatError) Unwrap() error { return ErrScript }

type Script struct {
	Format   Format
	Commands []Command
}

// Command holds an APDU for tag 22 or the value octets for an action or chain.
type Command struct {
	Tag   byte
	APDU  apdu.Command
	Value []byte
}

// Proactive reconstructs the D0 wrapper omitted in tables 5.3 and 5.6.
func (c Command) Proactive() (cat.Proactive, error) {
	if c.Tag != ImmediateAction && c.Tag != ErrorAction || len(c.Value) < 2 || len(c.Value) > 253 {
		return cat.Proactive{}, ErrScript
	}
	p, err := cat.ParseProactive(tlv.Append(nil, 0xd0, c.Value))
	if err != nil {
		return cat.Proactive{}, err
	}
	return p, ValidateAction(c.Tag, p)
}

// ValidateAction checks a proactive command supplied inline or through
// EFRMA (TS 102 226 V19.0.0 tables 5.5 and 5.9). DISPLAY TEXT and
// PLAY TONE use ETSI TS 102 223 V19.0.0 §§6.6.1, 6.6.5, 8.6–7 and 10.
func ValidateAction(tag byte, p cat.Proactive) error {
	if tag != ImmediateAction && tag != ErrorAction {
		return ErrScript
	}
	if err := p.Validate(); err != nil {
		return err
	}
	switch p.Details.Type {
	case cat.CmdRefresh:
		if tag == ErrorAction {
			return ErrScript
		}
	case 0x20: // PLAY TONE
		if p.Destination != cat.Earpiece || p.Details.Qualifier > 1 {
			return ErrScript
		}
	case 0x21: // DISPLAY TEXT
		if p.Destination != cat.Display || p.Details.Qualifier&0x7e != 0 {
			return ErrScript
		}
		texts := 0
		for _, o := range p.Objects {
			if o.Tag == cat.TagText {
				texts++
			}
		}
		if texts != 1 {
			return ErrScript
		}
	default:
		return ErrScript
	}
	return nil
}

func (c Command) IsAction(code byte) bool {
	return c.Tag == ImmediateAction && len(c.Value) == 1 && c.Value[0] == code
}

// ValidateRAM enforces the RAM-specific reset rule of §5.2.1.4.
func (s Script) ValidateRAM() error {
	if _, err := s.MarshalBinary(); err != nil {
		return err
	}
	if c := s.Commands[0]; c.Tag == Chaining && c.Value[0] == FirstPersistent {
		return ErrScript
	}
	return nil
}

// MatchSW compares only bits selected by mask. A mask of FFFF is exact.
func MatchSW(got, want, mask apdu.StatusWord) bool { return (got^want)&mask == 0 }

type validation struct{ chain, early bool }

func (v *validation) check(c Command, i int) error {
	if c.Tag == CAPDU {
		if len(c.Value) > 0 || apdu.Channel(c.APDU.CLA) != 0 {
			return ErrScript
		}
		return nil
	}
	a := c.APDU
	if a.CLA|a.INS|a.P1|a.P2 != 0 || a.Le != 0 || len(a.Data) != 0 || a.Extended {
		return ErrScript
	}
	val := c.Value
	switch c.Tag {
	case Chaining:
		if i != 0 || len(val) != 1 || val[0] != First && val[0] != FirstPersistent && val[0] != More && val[0] != Last {
			return ErrScript
		}
		v.chain = true
	case ImmediateAction, ErrorAction:
		switch {
		case len(val) == 0:
			if c.Tag != ErrorAction {
				return ErrScript
			}
		case len(val) > 1:
			if _, err := c.Proactive(); err != nil {
				return err
			}
		case c.IsAction(ProactiveSessionIndication):
			if i != 0 && (i != 1 || !v.chain) {
				return ErrScript
			}
		case c.IsAction(EarlyResponse):
			if v.early {
				return ErrScript
			}
			v.early = true
		case val[0] == 0 || val[0] > 127:
			return ErrScript
		}
	default:
		return ErrScript
	}
	return nil
}

func wrap(f Format, tag byte, body []byte) ([]byte, error) {
	if len(body) > tlv.Max {
		return nil, ErrScript
	}
	switch f {
	case Definite:
		return tlv.Append(make([]byte, 0, len(body)+5), tag, body), nil
	case Indefinite:
		out := make([]byte, len(body)+4)
		out[0], out[1] = tag+4, 0x80
		copy(out[2:], body)
		return out, nil
	}
	return nil, ErrScript
}

func unwrap(f Format, tag byte, b []byte) ([]byte, error) {
	switch f {
	case Definite:
		t, v, r, ok := tlv.Take(b)
		if ok && t == tag && len(r) == 0 {
			return v, nil
		}
	case Indefinite:
		if len(b) >= 4 && len(b) <= tlv.Max+4 && b[0] == tag+4 && b[1] == 0x80 && b[len(b)-2] == 0 && b[len(b)-1] == 0 {
			return b[2 : len(b)-2], nil
		}
	}
	return nil, ErrScript
}

func (s Script) MarshalBinary() ([]byte, error) {
	if len(s.Commands) == 0 || len(s.Commands) > MaxObjects {
		return nil, ErrScript
	}
	if s.Format == Compact {
		return compact(s.Commands)
	}
	var v validation
	// Most single-SMS scripts fit in this temporary buffer. The returned
	// template owns its storage independently of the APDUs.
	var scratch [137]byte
	body := scratch[:0]
	for i, c := range s.Commands {
		if err := v.check(c, i); err != nil {
			return nil, fmt.Errorf("command %d: %w", i+1, err)
		}
		value := c.Value
		if c.Tag == CAPDU {
			var err error
			value, err = c.APDU.MarshalBinary()
			if err != nil {
				return nil, fmt.Errorf("command %d: %w", i+1, err)
			}
		}
		body = tlv.Append(body, c.Tag, value)
		if len(body) > tlv.Max {
			return nil, ErrScript
		}
	}
	return wrap(s.Format, 0xaa, body)
}

// Parse detects command format per TS 102 226 V19.0.0 §5.3.
func Parse(b []byte) (Script, error) {
	s, err := ParsePrefix(b)
	if err != nil {
		return Script{}, err
	}
	return s, nil
}

// Count complete objects for allocation and check the final EOC before
// executing any prefix (TS 102 226 V19.0.0 table 5.2a). A malformed
// object can precede the marker. Only its length is needed to skip it.
func objectCapacity(rest []byte, indefinite bool) (int, error) {
	// Bound speculative allocation. Only indefinite templates need the
	// scan to continue past the reservation for the EOC check.
	const reserve = 128
	n := 0
	for len(rest) > 2 {
		if indefinite && rest[0] == 0 && rest[1] == 0 {
			return 0, ErrScript
		}
		_, _, next, ok := tlv.Take(rest)
		if !ok {
			break // ParsePrefix reports the broken object length.
		}
		rest = next
		n++
		if n == reserve && !indefinite {
			break
		}
	}
	return min(n, reserve), nil
}

// ParsePrefix is for card-side execution. If an expanded command object is
// malformed it returns the complete preceding objects and a *FormatError.
// The card can thus stop at the offending object as required by TS 102 226
// V19.0.0 §5.2.2. An invalid outer template never yields a prefix.
func ParsePrefix(b []byte) (Script, error) {
	if len(b) == 0 {
		return Script{}, ErrScript
	}
	if b[0]&3 == 0 {
		return parseCompact(b)
	}
	f := Definite
	if b[0] == 0xae {
		f = Indefinite
	}
	body, err := unwrap(f, 0xaa, b)
	if err != nil || len(body) == 0 {
		return Script{}, ErrScript
	}
	s := Script{Format: f}
	var capacity int
	if f == Indefinite || len(body) > 16 {
		objects := body
		if f == Indefinite {
			objects = b[2:]
		}
		capacity, err = objectCapacity(objects, f == Indefinite)
		if err != nil {
			return Script{}, err
		}
	}
	var v validation
	for len(body) > 0 {
		i := len(s.Commands)
		if i == MaxObjects {
			return Script{}, ErrScript
		}
		if len(body) < 2 {
			return s, &FormatError{i + 1, 3}
		}
		t, x, r, ok := tlv.Take(body)
		if !ok {
			return s, &FormatError{i + 1, 2}
		}
		c := Command{Tag: t}
		switch t {
		case CAPDU:
			c.APDU, err = apdu.ParseCommand(x)
			if err != nil {
				return s, &FormatError{i + 1, 2}
			}
		case ImmediateAction, ErrorAction, Chaining:
			c.Value = bytes.Clone(x)
		default:
			return s, &FormatError{i + 1, 1}
		}
		if err := v.check(c, i); err != nil {
			return s, &FormatError{i + 1, 2}
		}
		if i == 0 && capacity > 1 {
			s.Commands = make([]Command, 0, capacity)
		}
		s.Commands = append(s.Commands, c)
		body = r
	}
	return s, nil
}

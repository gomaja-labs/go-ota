package script

import (
	"bytes"
	"encoding/binary"

	"github.com/gomaja-labs/go-ota/internal/tlv"
	"github.com/gomaja-labs/go-uicc/apdu"
)

// Failure reports a BadFormat, ImmediateAction or Chaining result
// (TS 102 226 V19.0.0 §5.2.2 tables 5.12–16).
type Failure struct{ Tag, Code byte }

// Response carries the wire-visible results. Indefinite scripts omit
// Executed, which is zero in that representation.
type Response struct {
	Format   Format
	Executed int
	APDUs    []apdu.Response
	Failure  *Failure
}

// Results projects all executed C-APDUs into the reply required for this
// format. executed includes actions and chaining objects through the point
// of early response or termination.
func Results(s Script, executed int, all []apdu.Response) (Response, error) {
	if executed < 1 || executed > len(s.Commands) {
		return Response{}, ErrScript
	}
	r := Response{Format: s.Format}
	if s.Format != Indefinite {
		r.Executed = executed
	}
	j := 0
	for _, c := range s.Commands[:executed] {
		if c.Tag != CAPDU {
			continue
		}
		if j >= len(all) {
			return Response{}, ErrScript
		}
		if s.Format == Indefinite || j == len(all)-1 || s.Format == Definite && c.APDU.Le != 0 {
			a := all[j]
			a.Data = bytes.Clone(a.Data)
			r.APDUs = append(r.APDUs, a)
		}
		j++
	}
	if j != len(all) {
		return Response{}, ErrScript
	}
	return r, r.validate()
}

func (r Response) validate() error {
	if len(r.APDUs) > MaxObjects {
		return ErrScript
	}
	switch r.Format {
	case Compact:
		if r.Executed < 1 || r.Executed > 255 || len(r.APDUs) != 1 || r.Failure != nil {
			return ErrScript
		}
	case Definite:
		if r.Executed < 1 || r.Executed > MaxObjects || len(r.APDUs) > r.Executed {
			return ErrScript
		}
	case Indefinite:
		if r.Executed != 0 {
			return ErrScript
		}
	default:
		return ErrScript
	}
	if e := r.Failure; e != nil {
		if e.Code < 1 || e.Code > 3 || r.Format == Definite && len(r.APDUs) >= r.Executed {
			return ErrScript
		}
		switch e.Tag {
		case BadFormat:
		case ImmediateAction, Chaining:
			if len(r.APDUs) != 0 || e.Tag == ImmediateAction && e.Code != 1 || r.Format == Definite && r.Executed != 1 {
				return ErrScript
			}
		default:
			return ErrScript
		}
	}
	return nil
}

// The count is a minimal, non-negative BER INTEGER, including a leading
// zero when needed to preserve the sign (TS 102 226 V19.0.0 table 5.11).
func countBytes(n int) []byte {
	switch {
	case n < 128:
		return []byte{byte(n)}
	case n < 32768:
		return []byte{byte(n >> 8), byte(n)}
	default:
		return []byte{0, byte(n >> 8), byte(n)}
	}
}

func (r Response) MarshalBinary() ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.Format == Compact {
		a := r.APDUs[0]
		if len(a.Data) > tlv.Max {
			return nil, ErrScript
		}
		return append([]byte{byte(r.Executed), a.SW.SW1(), a.SW.SW2()}, a.Data...), nil
	}
	var body []byte
	if r.Format == Definite {
		body = tlv.Append(nil, Count, countBytes(r.Executed))
	}
	for _, a := range r.APDUs {
		if len(a.Data) > tlv.Max-2 {
			return nil, ErrScript
		}
		body = tlv.AppendLength(append(body, RAPDU), len(a.Data)+2)
		body = append(body, a.Data...)
		body = append(body, a.SW.SW1(), a.SW.SW2())
		if len(body) > tlv.Max {
			return nil, ErrScript
		}
	}
	if e := r.Failure; e != nil {
		body = tlv.Append(body, e.Tag, []byte{e.Code})
	}
	return wrap(r.Format, 0xab, body)
}

// ParseResponse requires the original format because compact counts can
// equal the tags of expanded responses.
func ParseResponse(f Format, b []byte) (Response, error) {
	r := Response{Format: f}
	if f == Compact {
		if len(b) < 3 || len(b) > tlv.Max+3 || b[0] == 0 {
			return Response{}, ErrScript
		}
		r.Executed = int(b[0])
		r.APDUs = []apdu.Response{{SW: apdu.StatusWord(binary.BigEndian.Uint16(b[1:3])), Data: bytes.Clone(b[3:])}}
		return r, nil
	}
	body, err := unwrap(f, 0xab, b)
	if err != nil {
		return Response{}, err
	}
	if f == Definite {
		tag, x, rest, ok := tlv.Take(body)
		if !ok || tag != Count || len(x) < 1 || len(x) > 3 || x[0]&128 != 0 {
			return Response{}, ErrScript
		}
		for _, v := range x {
			r.Executed = r.Executed<<8 | int(v)
		}
		if !bytes.Equal(countBytes(r.Executed), x) {
			return Response{}, ErrScript
		}
		body = rest
	}
	for len(body) > 0 {
		tag, x, rest, ok := tlv.Take(body)
		if !ok || len(r.APDUs) >= MaxObjects {
			return Response{}, ErrScript
		}
		if tag == RAPDU {
			if len(x) < 2 {
				return Response{}, ErrScript
			}
			n := len(x) - 2
			r.APDUs = append(r.APDUs, apdu.Response{Data: bytes.Clone(x[:n]), SW: apdu.StatusWord(binary.BigEndian.Uint16(x[n:]))})
		} else {
			if len(rest) > 0 || len(x) != 1 {
				return Response{}, ErrScript
			}
			r.Failure = &Failure{tag, x[0]}
		}
		body = rest
	}
	if err := r.validate(); err != nil {
		return Response{}, err
	}
	return r, nil
}

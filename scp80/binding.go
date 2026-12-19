package scp80

import (
	"encoding/binary"

	"github.com/gomaja-labs/go-ota/internal/tlv"
)

// Binding separates bearer framing from packet security. Body length is
// the number of octets following CHL/RHL. Split must return a prefix of raw.
// CheckPrefix supplies any bytes covered before the on-wire prefix.
type Binding interface {
	Prefix(response bool, header, body int) ([]byte, error)
	Split(raw []byte, response bool) (prefix []byte, header int, err error)
	CheckPrefix(response bool) []byte
}

type binding byte

const (
	// SMSPP uses fixed CPL/RPL and CHL/RHL, excluding UDH on the wire here.
	SMSPP binding = iota
	// Generic is the BER profile for CAT_TP and TCP/IP, TS 102 225 V19.0.0 §§6–7.
	Generic
)

func (b binding) Prefix(response bool, header, body int) ([]byte, error) {
	if header < 0 || header > 255 || body < header || body > tlv.Max {
		return nil, ErrPacket
	}
	if b == SMSPP {
		if body > 65534 {
			return nil, ErrPacket
		}
		return append(binary.BigEndian.AppendUint16(nil, uint16(body+1)), byte(header)), nil
	}
	id := byte(1)
	if response {
		id = 2
	}
	h := tlv.AppendLength(nil, header)
	if body > tlv.Max-len(h) {
		return nil, ErrPacket
	}
	return append(tlv.AppendLength([]byte{id}, body+len(h)), h...), nil
}

func (b binding) Split(raw []byte, response bool) ([]byte, int, error) {
	if len(raw) < 3 {
		return nil, 0, ErrPacket
	}
	if b == SMSPP {
		if int(binary.BigEndian.Uint16(raw)) != len(raw)-2 {
			return nil, 0, ErrPacket
		}
		return raw[:3], int(raw[2]), nil
	}
	if !response && raw[0] != 1 || response && raw[0] != 2 {
		return nil, 0, ErrPacket
	}
	n, x, ok := tlv.Length(raw[1:])
	if !ok || n != len(x) {
		return nil, 0, ErrPacket
	}
	hl, body, ok := tlv.Length(x)
	if !ok {
		return nil, 0, ErrPacket
	}
	return raw[:len(raw)-len(body)], hl, nil
}

// TS 31.115 V19.0.0 §§4.4–4.5 use the same virtual UDH even after
// concatenation. The command checksum begins at CPL (§§4.2–4.3).
func (b binding) CheckPrefix(response bool) []byte {
	if b == SMSPP && response {
		return []byte{2, 0x71, 0}
	}
	return nil
}

// Frame describes structural boundaries only. In an encrypted packet the
// counter, padding count and status are not available before decryption.
type Frame struct {
	Response     bool
	HeaderLength int
	BodyLength   int
	SPI          SPI
	KIc, KID     byte
	TAR          TAR
}

func split(raw []byte, response bool, b Binding) (Frame, int, error) {
	if b == nil {
		return Frame{}, 0, ErrPacket
	}
	prefix, hl, err := b.Split(raw, response)
	if err != nil {
		return Frame{}, 0, err
	}
	pos := len(prefix)
	fixed := 13
	if response {
		fixed = 10
	}
	if hl < fixed || hl > len(raw)-pos {
		return Frame{}, 0, ErrPacket
	}
	f := Frame{Response: response, HeaderLength: hl, BodyLength: len(raw) - pos}
	if !response {
		f.SPI = SPI{raw[pos], raw[pos+1]}
		f.KIc, f.KID = raw[pos+2], raw[pos+3]
		pos += 4
	}
	f.TAR = TAR(raw[pos])<<16 | TAR(raw[pos+1])<<8 | TAR(raw[pos+2])
	return f, pos + 3, nil
}

// Inspect reads only untrusted routing information.
func Inspect(raw []byte, response bool, b Binding) (Frame, error) {
	f, _, err := split(raw, response, b)
	return f, err
}

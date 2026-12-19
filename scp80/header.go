// Package scp80 seals and opens secured packets per ETSI TS 102 225
// V19.0.0 §§4–7 and 3GPP TS 31.115 V19.0.0 §§4, 7. A receiver must
// enforce its own minimum security policy and persist accepted counters.
package scp80

import (
	"errors"

	"github.com/gomaja-labs/go-uicc/aid"
)

var (
	ErrPacket      = errors.New("scp80: malformed packet")
	ErrSPI         = errors.New("scp80: invalid security parameters")
	ErrCounter     = errors.New("scp80: invalid counter")
	ErrCorrelation = errors.New("scp80: response does not match command")
)

const MaxCounter uint64 = 1<<40 - 1

type TAR = aid.TAR
type Integrity byte

const (
	None Integrity = iota
	RC
	CC
)

type CounterMode byte

const (
	NoCounter CounterMode = iota
	Informational
	Higher
	Next
)

type PoRMode byte

const (
	NoPoR PoRMode = iota
	Always
	OnError
)

// SPI is the two-octet Security Parameter Indicator (TS 102 225 V19.0.0
// §5.1.1 and TS 31.115 V19.0.0 §4.2).
type SPI [2]byte

func (s SPI) Integrity() Integrity         { return Integrity(s[0] & 3) }
func (s SPI) Ciphered() bool               { return s[0]&4 != 0 }
func (s SPI) Counter() CounterMode         { return CounterMode(s[0] >> 3 & 3) }
func (s SPI) PoR() PoRMode                 { return PoRMode(s[1] & 3) }
func (s SPI) ResponseIntegrity() Integrity { return Integrity(s[1] >> 2 & 3) }
func (s SPI) ResponseCiphered() bool       { return s[1]&16 != 0 }
func (s SPI) Submit() bool                 { return s[1]&32 != 0 }
func (s SPI) Validate() error {
	if s[0]&0xe0 != 0 || s[1]&0xc0 != 0 || s.Integrity() > CC || s.PoR() > OnError ||
		s.ResponseIntegrity() != None && s.ResponseIntegrity() != s.Integrity() ||
		s.ResponseCiphered() && (!s.Ciphered() || s.Integrity() != CC) {
		return ErrSPI
	}
	return nil
}

// Header contains the command parameters. PCNTR is computed when sealing.
// CCLength is the provisioned checksum size, default 8. Configure 4 only for
// a key provisioned for that length. 16 is a non-ETSI extension.
type Header struct {
	SPI      SPI
	KIc, KID byte
	TAR      TAR
	CNTR     uint64
	PCNTR    byte
	CCLength int
}

// KVN applies TS 102 225 V19.0.0 annex A.2 to the key identifiers
// selected by the SPI. Unused identifiers are ignored on receipt (§5.1.0).
func (h Header) KVN() (byte, error) {
	a, b := h.KIc>>4, h.KID>>4
	if !h.SPI.Ciphered() {
		a = 0
	}
	if h.SPI.Integrity() == None {
		b = 0
	}
	if a != 0 && b != 0 && a != b {
		return 0, ErrKey
	}
	return max(a, b), nil
}

type Command struct {
	Header
	Data          []byte
	Authenticated bool
}

// Status codes are from TS 102 225 V19.0.0 table 5 and TS 31.115
// V19.0.0 §7. C0 through FE are proprietary.
type Status byte

const (
	OK Status = iota
	CheckFailed
	CounterLow
	CounterHigh
	CounterBlocked
	CipherError
	SecurityError
	InsufficientMemory
	MoreTime
	UnknownTAR
	InsufficientSecurity
	ViaSubmit
	ViaUSSD
)

func (s Status) Valid() bool { return s <= ViaUSSD || s >= 0xc0 && s <= 0xfe }

// Response is correlated to the original command. Authenticated is true
// only after checking a cryptographic checksum, never for a CRC or a bare
// security error. Status alone is insufficient evidence of an update.
type Response struct {
	Status        Status
	TAR           TAR
	CNTR          uint64
	PCNTR         byte
	Data          []byte
	Authenticated bool
}

type protection struct {
	integrity   Integrity
	size, block int
}

// CommandSizes returns the check field length and cipher block size in
// octets, with zero for an unused operation. Sizing without a key requires
// explicit algorithm identifiers. The same profile checks apply to sealing.
func (h Header) CommandSizes() (check, block int, err error) {
	if err := h.validateSender(); err != nil {
		return 0, 0, err
	}
	p, err := h.layout(false, 0)
	if err != nil {
		return 0, 0, err
	}
	return p.size, p.block, nil
}

func (h Header) validateSender() error {
	if !h.SPI.Ciphered() && h.KIc != 0 || h.SPI.Integrity() == None && h.KID != 0 {
		return ErrSPI
	}
	// TS 102 225 V19.0.0 §5.1.0 requires zeroes in unused fields.
	if h.SPI.PoR() == NoPoR && (h.SPI.ResponseIntegrity() != None || h.SPI.ResponseCiphered() || h.SPI.Submit()) {
		return ErrSPI
	}
	return nil
}

func (h Header) protection(response bool, c Crypter) (protection, error) {
	var implicit Algorithm
	if specified, ok := c.(AlgorithmCrypter); ok {
		implicit = specified.Algorithm()
		if implicit.BlockSize() == 0 {
			return protection{}, ErrKey
		}
	}
	p, err := h.layout(response, implicit)
	if err == nil && c == nil && (p.block != 0 || p.integrity == CC) {
		return protection{}, ErrKey
	}
	return p, err
}

func (h Header) layout(response bool, implicit Algorithm) (protection, error) {
	var p protection
	if err := h.SPI.Validate(); err != nil {
		return p, err
	}
	if h.TAR > 0xffffff {
		return p, ErrPacket
	}
	if h.CNTR > MaxCounter || h.SPI.Counter() == NoCounter && h.CNTR != 0 {
		return p, ErrCounter
	}
	if _, err := h.KVN(); err != nil {
		return p, err
	}
	p.integrity = h.SPI.Integrity()
	ciphered := h.SPI.Ciphered()
	if response {
		p.integrity = h.SPI.ResponseIntegrity()
		ciphered = h.SPI.ResponseCiphered()
	}
	alg := func(id byte) (Algorithm, error) {
		a := Algorithm(id & 15)
		if a == 0 {
			a = implicit
		}
		if a.BlockSize() == 0 || implicit != 0 && a != implicit {
			return 0, ErrKey
		}
		if a == AES && h.SPI.Counter() < Higher {
			return 0, ErrSPI
		}
		return a, nil
	}
	if ciphered {
		a, err := alg(h.KIc)
		if err != nil {
			return p, err
		}
		p.block = a.BlockSize()
	}
	switch p.integrity {
	case CC:
		a, err := alg(h.KID)
		if err != nil {
			return p, err
		}
		p.size = h.CCLength
		if p.size == 0 {
			p.size = 8
		}
		if p.size != 4 && p.size != 8 && p.size != 16 || p.size > a.BlockSize() {
			return p, ErrKey
		}
	case RC:
		switch h.KID & 15 {
		case 1:
			p.size = 2
		case 5:
			p.size = 4
		default:
			return p, ErrKey
		}
	}
	return p, nil
}

package scp80

import (
	"bytes"
	"crypto/subtle"

	"github.com/gomaja-labs/go-ota/internal/tlv"
)

// SealCommand returns one complete packet without any SMS user data header.
func SealCommand(h Header, data []byte, c Crypter, b Binding) ([]byte, error) {
	if err := h.validateSender(); err != nil {
		return nil, err
	}
	return seal(h, false, OK, data, c, b)
}

// TS 102 225 V19.0.0 §4.1 item 4 and §5.2 table 5. Only these errors
// can be reported when the sender cannot be authenticated.
func bareError(s Status) bool {
	switch s {
	case CheckFailed, CipherError, SecurityError, UnknownTAR, InsufficientSecurity:
		return true
	}
	return false
}

// SealResponse mirrors the request's TAR, counter and PoR protection
// (TS 102 225 V19.0.0 §4.1 item 3). SecurityError always produces a
// bare response. Pass a nil Crypter for CheckFailed, CipherError,
// UnknownTAR or InsufficientSecurity only to emit an unauthenticated
// error with a zero counter (§4.1 item 4).
func SealResponse(sent Header, status Status, data []byte, c Crypter, b Binding) ([]byte, error) {
	if !status.Valid() || status != OK && status < 0xc0 && len(data) != 0 {
		return nil, ErrPacket
	}
	if status == SecurityError || c == nil && bareError(status) {
		sent = Header{TAR: sent.TAR}
		c = nil
	}
	return seal(sent, true, status, data, c, b)
}

func seal(h Header, response bool, status Status, data []byte, c Crypter, b Binding) ([]byte, error) {
	if b == nil || len(data) > tlv.Max {
		return nil, ErrPacket
	}
	p, err := h.protection(response, c)
	if err != nil {
		return nil, err
	}
	fixed, private := 13, 6
	if response {
		fixed, private = 10, 7
	}
	pad := 0
	if p.block != 0 {
		pad = (p.block - (private+p.size+len(data))%p.block) % p.block
	}
	hl := fixed + p.size
	prefix, err := b.Prefix(response, hl, hl+len(data)+pad)
	if err != nil {
		return nil, err
	}
	packet := make([]byte, 0, len(prefix)+hl+len(data)+pad)
	packet = append(packet, prefix...)
	if !response {
		packet = append(packet, h.SPI[0], h.SPI[1], h.KIc, h.KID)
	}
	packet = append(packet, byte(h.TAR>>16), byte(h.TAR>>8), byte(h.TAR))
	start := len(packet)
	for shift := 32; shift >= 0; shift -= 8 {
		packet = append(packet, byte(h.CNTR>>shift))
	}
	packet = append(packet, byte(pad))
	if response {
		packet = append(packet, byte(status))
	}
	at := len(packet)
	packet = append(packet, make([]byte, p.size)...)
	packet = append(packet, data...)
	packet = append(packet, make([]byte, pad)...)
	if p.size != 0 {
		check, err := checkBytes(b, response, packet[:at], nil, packet[at+p.size:], p, c)
		if err != nil {
			clear(packet)
			return nil, err
		}
		copy(packet[at:], check[:p.size])
	}
	if p.block > 0 {
		// The packet is private until sealing completes. External providers
		// still see the original read-only Crypter interface.
		if sw, ok := c.(*SoftwareCrypter); ok {
			if _, err := sw.cbc(packet[start:], packet[start:], false); err != nil {
				clear(packet)
				return nil, err
			}
			return packet, nil
		}
		enc, err := c.Encrypt(packet[start:])
		if err != nil {
			clear(packet)
			return nil, err
		}
		if len(enc) != len(packet)-start {
			clear(packet)
			return nil, ErrKey
		}
		copy(packet[start:], enc)
	}
	return packet, nil
}

// TS 102 225 §§5.1.0, 5.2. Skip the check itself and include padding.
// On receive the header spans the wire and the decrypted body. Join
// those portions directly and detach even a provider's aliased result.
func checkBytes(b Binding, response bool, head, private, tail []byte, p protection, c Crypter) ([16]byte, error) {
	input := bytes.Join([][]byte{b.CheckPrefix(response), head, private, tail}, nil)
	defer clear(input)
	check, err := checksum(input, p.size, p.integrity, c)
	var tag [16]byte
	copy(tag[:], check)
	return tag, err
}

// OpenCommand pins CC to eight bytes by default. Pass one provisioned
// length for a different profile. Never infer the key's tag length from CHL.
func OpenCommand(raw []byte, c Crypter, b Binding, ccLength ...int) (Command, error) {
	f, pos, err := split(raw, false, b)
	if err != nil {
		return Command{}, err
	}
	h := Header{TAR: f.TAR, SPI: f.SPI, KIc: f.KIc, KID: f.KID}
	// Receivers ignore reserved bits (TS 102 225 V19.0.0 §5.1.1).
	// The check still covers the transmitted SPI, including those bits.
	h.SPI[0] &= 0x1f
	h.SPI[1] &= 0x3f
	if h.SPI.PoR() == NoPoR {
		h.SPI[1] = 0
	}
	if len(ccLength) > 1 {
		return Command{}, ErrKey
	}
	if len(ccLength) == 1 {
		h.CCLength = ccLength[0]
	}
	r, err := open(raw, pos, f, h, c, b)
	if err != nil {
		return Command{}, err
	}
	h.CNTR = r.CNTR
	h.PCNTR = r.PCNTR
	return Command{Header: h, Data: r.Data, Authenticated: r.Authenticated}, nil
}

// OpenResponse checks the PoR using the original command's settings. Only
// data-free errors 01, 05, 06, 09 and 0A with RHL 10 and zero CNTR and
// PCNTR can omit requested protection (TS 102 225 V19.0.0 §§4.1, 5.2).
func OpenResponse(raw []byte, sent Header, c Crypter, b Binding) (Response, error) {
	f, pos, err := split(raw, true, b)
	if err != nil {
		return Response{}, err
	}
	if f.TAR != sent.TAR {
		return Response{}, ErrCorrelation
	}
	if body := raw[pos:]; f.HeaderLength == 10 && len(body) == 7 && [6]byte(body) == [6]byte{} && bareError(Status(body[6])) {
		return Response{TAR: f.TAR, Status: Status(body[6])}, nil
	}
	r, err := open(raw, pos, f, sent, c, b)
	if err != nil {
		return Response{}, err
	}
	if r.CNTR != sent.CNTR {
		return Response{}, ErrCorrelation
	}
	if !r.Status.Valid() || r.Status == SecurityError || r.Status != OK && r.Status < 0xc0 && len(r.Data) > 0 {
		return Response{}, ErrPacket
	}
	return r, nil
}

func open(raw []byte, pos int, f Frame, h Header, c Crypter, b Binding) (Response, error) {
	p, err := h.protection(f.Response, c)
	if err != nil {
		return Response{}, err
	}
	private, fixed := 6, 13
	if f.Response {
		private, fixed = 7, 10
	}
	if f.HeaderLength != fixed+p.size {
		return Response{}, ErrPacket
	}
	body := raw[pos:]
	if p.block != 0 {
		if len(body)%p.block != 0 {
			return Response{}, ErrPacket
		}
		plain, err := c.Decrypt(body)
		if err != nil {
			return Response{}, err
		}
		defer clear(plain)
		if len(plain) != len(body) {
			return Response{}, ErrKey
		}
		body = plain
	}
	data := body[private+p.size:]
	if p.size != 0 {
		tag, err := checkBytes(b, f.Response, raw[:pos], body[:private], data, p, c)
		if err != nil {
			return Response{}, err
		}
		if subtle.ConstantTimeCompare(tag[:p.size], body[private:private+p.size]) != 1 {
			return Response{}, ErrIntegrity
		}
	}
	pad := int(body[5])
	// On an unciphered packet PCNTR is unused (§§5.1.0, 5.2).
	// Still include its on-wire value in the integrity calculation.
	if p.block == 0 {
		pad = 0
	}
	if pad > len(data) || pad != 0 && pad >= p.block {
		return Response{}, ErrPacket
	}
	r := Response{TAR: f.TAR, PCNTR: byte(pad), Authenticated: p.integrity == CC}
	for _, v := range body[:5] {
		r.CNTR = r.CNTR<<8 | uint64(v)
	}
	if f.Response {
		r.Status = Status(body[6])
	}
	if h.SPI.Counter() == NoCounter {
		r.CNTR = 0
	}
	r.Data = bytes.Clone(data[:len(data)-pad])
	return r, nil
}

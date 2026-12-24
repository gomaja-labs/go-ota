package scp80

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash/crc32"
)

var (
	ErrKey       = errors.New("scp80: incompatible key or algorithm")
	ErrIntegrity = errors.New("scp80: integrity check failed")
)

// Crypter operates on one provisioned key set. CC returns the leftmost n
// bytes. CBC operations use zero IVs and require block-aligned inputs.
// Implementations must not retain or modify the caller's buffers.
// Decrypt transfers ownership of its result to the caller, which clears
// the returned plaintext after use. See AlgorithmCrypter for implicit IDs.
type Crypter interface {
	CC(msg []byte, n int) ([]byte, error)
	Encrypt(plain []byte) ([]byte, error)
	Decrypt(ciphertext []byte) ([]byte, error)
}

// AlgorithmCrypter optionally identifies the algorithm provisioned for
// this key set (TS 102 225 V19.0.0 §§5.1.2–3). It supplies implicit
// algorithm identifiers and must agree with any explicit identifiers.
// A plain Crypter requires explicit algorithm identifiers.
type AlgorithmCrypter interface {
	Crypter
	Algorithm() Algorithm
}

// Algorithm is the low nibble of KIc or cryptographic KID.
type Algorithm byte

const (
	AES        Algorithm = 0x02
	TripleDES2 Algorithm = 0x05
	TripleDES3 Algorithm = 0x09
)

// BlockSize returns zero for an unknown algorithm.
func (a Algorithm) BlockSize() int {
	switch a {
	case AES:
		return aes.BlockSize
	case TripleDES2, TripleDES3:
		return des.BlockSize
	}
	return 0
}

// SoftwareCrypter holds independent CBC and checksum keys. Its zero value
// cannot perform cryptographic operations.
type SoftwareCrypter struct {
	enc, mac cipher.Block
	alg      Algorithm
}

// NewAES accepts 16, 24 or 32 octets per key (ETSI TS 102 225 V19.0.0
// §§5.1.2–3). Omit a key only if that operation is never requested.
func NewAES(kic, kid []byte) (*SoftwareCrypter, error) {
	return newSoftware(AES, kic, kid)
}

type LegacyPolicy uint8

const LegacyOptIn LegacyPolicy = 1

// NewTripleDES supports deployed pre-Release 18 profiles only. These
// identifiers are reserved in TS 102 225 V19.0.0 §§5.1.2–3.
func NewTripleDES(opt LegacyPolicy, kic, kid []byte) (*SoftwareCrypter, error) {
	if opt != LegacyOptIn {
		return nil, ErrKey
	}
	n := max(len(kic), len(kid))
	if n != 16 && n != 24 {
		return nil, ErrKey
	}
	alg := TripleDES2
	if n == 24 {
		alg = TripleDES3
	}
	return newSoftware(alg, kic, kid)
}

func newSoftware(alg Algorithm, kic, kid []byte) (*SoftwareCrypter, error) {
	if len(kic)+len(kid) == 0 {
		return nil, ErrKey
	}
	block := func(k []byte) (cipher.Block, error) {
		if len(k) == 0 {
			return nil, nil
		}
		if alg == AES {
			return aes.NewCipher(k)
		}
		switch {
		case alg == TripleDES2 && len(k) == 16:
			full := append(append([]byte(nil), k...), k[:8]...)
			defer clear(full)
			return des.NewTripleDESCipher(full)
		case alg == TripleDES3 && len(k) == 24:
			return des.NewTripleDESCipher(k)
		}
		return nil, ErrKey
	}
	e, err := block(kic)
	if err != nil {
		return nil, errors.Join(ErrKey, err)
	}
	m, err := block(kid)
	if err != nil {
		return nil, errors.Join(ErrKey, err)
	}
	return &SoftwareCrypter{enc: e, mac: m, alg: alg}, nil
}

func (c *SoftwareCrypter) Algorithm() Algorithm {
	if c == nil {
		return 0
	}
	return c.alg
}

func (c *SoftwareCrypter) Encrypt(plain []byte) ([]byte, error) { return c.cbc(nil, plain, false) }
func (c *SoftwareCrypter) Decrypt(ciphertext []byte) ([]byte, error) {
	return c.cbc(nil, ciphertext, true)
}

func (c *SoftwareCrypter) cbc(out, src []byte, decrypt bool) ([]byte, error) {
	if c == nil || c.enc == nil {
		return nil, ErrKey
	}
	n := c.enc.BlockSize()
	if len(src)%n != 0 {
		return nil, ErrPacket
	}
	iv := make([]byte, n)
	var mode cipher.BlockMode
	if decrypt {
		mode = cipher.NewCBCDecrypter(c.enc, iv)
	} else {
		mode = cipher.NewCBCEncrypter(c.enc, iv)
	}
	if out == nil {
		out = make([]byte, len(src))
	}
	mode.CryptBlocks(out, src)
	return out, nil
}

// CC implements SP 800-38B (2016) §§6.1–2 and the legacy zero-padded
// triple DES CBC checksum in TS 102 225 V19.0.0 §5.1.3.1.
func (c *SoftwareCrypter) CC(msg []byte, n int) ([]byte, error) {
	if c == nil || c.mac == nil || n != 4 && n != 8 && n != 16 || n > c.mac.BlockSize() {
		return nil, ErrKey
	}
	size := c.mac.BlockSize()
	state := make([]byte, size)
	for len(msg) > size {
		subtle.XORBytes(state, state, msg[:size])
		c.mac.Encrypt(state, state)
		msg = msg[size:]
	}
	subtle.XORBytes(state, state, msg)
	if c.alg == AES {
		var k [16]byte
		c.mac.Encrypt(k[:], k[:])
		double(&k)
		if len(msg) < 16 {
			state[len(msg)] ^= 0x80
			double(&k)
		}
		subtle.XORBytes(state, state, k[:])
		clear(k[:])
	}
	c.mac.Encrypt(state, state)
	clear(state[n:])
	return state[:n:n], nil
}

// SP 800-38B §6.1, Rb = 0x87 for 128-bit blocks.
func double(k *[16]byte) {
	mask := byte(0) - (k[0] >> 7)
	for i := range 15 {
		k[i] = k[i]<<1 | k[i+1]>>7
	}
	k[15] = k[15]<<1 ^ (mask & 0x87)
}

// CRC16 and CRC32 implement TS 102 225 V19.0.0 §5.1.3.2 and annex B.
// Both are transmitted most significant octet first. Neither authenticates.
func CRC16(b []byte) uint16 {
	v := uint16(0xffff)
	for _, x := range b {
		v ^= uint16(x)
		for range 8 {
			v = (v >> 1) ^ (0x8408 * (v & 1))
		}
	}
	return ^v
}
func CRC32(b []byte) uint32 { return crc32.ChecksumIEEE(b) }

func checksum(msg []byte, n int, integrity Integrity, c Crypter) ([]byte, error) {
	switch integrity {
	case None:
		return nil, nil
	case RC:
		if n == 2 {
			return binary.BigEndian.AppendUint16(nil, CRC16(msg)), nil
		}
		return binary.BigEndian.AppendUint32(nil, CRC32(msg)), nil
	case CC:
		if c == nil {
			return nil, ErrKey
		}
		tag, err := c.CC(msg, n)
		if err != nil {
			return nil, err
		}
		if len(tag) != n {
			return nil, ErrKey
		}
		return tag, nil
	}
	return nil, ErrPacket
}

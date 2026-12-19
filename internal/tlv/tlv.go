// Package tlv handles ETSI TS 101 220 V19.1.0 §7.1.2 definite lengths
// and opaque one-byte tags. Script tags 22 and 23 carry APDUs, even
// though their constructed bit is set.
package tlv

const Max = 0xffffff

// AppendLength requires a length in [0, Max].
func AppendLength(b []byte, n int) []byte {
	switch {
	case n < 128:
		return append(b, byte(n))
	case n < 256:
		return append(b, 0x81, byte(n))
	case n < 65536:
		return append(b, 0x82, byte(n>>8), byte(n))
	default:
		return append(b, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
}

// Length rejects indefinite and non-minimal encodings.
func Length(b []byte) (int, []byte, bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	if b[0] < 128 {
		return int(b[0]), b[1:], true
	}
	size := int(b[0] & 127)
	if size < 1 || size > 3 || len(b) <= size || b[1] == 0 {
		return 0, nil, false
	}
	n := 0
	for _, x := range b[1 : 1+size] {
		n = n<<8 | int(x)
	}
	return n, b[1+size:], n >= 128
}

// Append requires len(value) <= Max.
func Append(b []byte, tag byte, value []byte) []byte {
	return append(AppendLength(append(b, tag), len(value)), value...)
}

func Take(b []byte) (tag byte, value, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	n, b2, ok := Length(b[1:])
	if !ok || n > len(b2) {
		return 0, nil, nil, false
	}
	return b[0], b2[:n:n], b2[n:], true
}

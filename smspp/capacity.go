package smspp

import "github.com/gomaja-labs/go-ota/scp80"

// Capacity is the total packet size and the largest script fitting the
// same number of segments. PacketBytes excludes all UDHs.
type Capacity struct{ Segments, PacketBytes, ScriptBudget, Padding int }

// CapacityPlanner uses eight-byte CCs, or CRC-32 for RC. Use CapacityFor
// to supply a different checksum size or CRC identifier.
func CapacityPlanner(payloadLen int, spi scp80.SPI, keyAlg scp80.Algorithm, ref16bit bool) (Capacity, error) {
	h := scp80.Header{SPI: spi}
	if spi.Ciphered() {
		h.KIc = byte(keyAlg)
	}
	switch spi.Integrity() {
	case scp80.RC:
		h.KID = 5
	case scp80.CC:
		h.KID = byte(keyAlg)
	}
	return CapacityFor(payloadLen, h, ref16bit)
}

// CapacityFor applies TS 31.115 V19.0.0 §§4.2–3. The clear command prefix
// is ten octets. CBC covers CNTR, PCNTR, the check field and the payload.
func CapacityFor(payloadLen int, h scp80.Header, ref16bit bool) (Capacity, error) {
	if payloadLen < 0 || payloadLen > 65535 {
		return Capacity{}, ErrSMS
	}
	check, block, err := h.CommandSizes()
	if err != nil {
		return Capacity{}, err
	}
	block = max(1, block)
	pad := (block - (6+check+payloadLen)%block) % block
	total := 16 + check + payloadLen + pad
	count, capacity := 1, 137
	if total > capacity {
		next := 134
		if ref16bit {
			next--
		}
		count = (total + 2 + next - 1) / next
		if count > 255 {
			return Capacity{}, ErrSMS
		}
		capacity = count*next - 2
	}
	return Capacity{Segments: count, PacketBytes: total, Padding: pad, ScriptBudget: (capacity-10)/block*block - 6 - check}, nil
}

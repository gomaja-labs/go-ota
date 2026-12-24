package smspp

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

func TestCollectorOwnership(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 300)
	makeParts := func(number string, ref uint16, wide bool) []TPDU {
		t.Helper()
		parts, err := Deliver(raw, Options{Originator: number, Reference: ref, Ref16Bit: wide})
		if err != nil || len(parts) != 3 {
			t.Fatal(len(parts), err)
		}
		return parts
	}
	const number = "+12025550123"
	parts := makeParts(number, 12, false)
	var c Collector
	if b, ok, err := c.Add(parts[1]); b != nil || ok || err != nil {
		t.Fatal(b, ok, err)
	}
	for _, part := range []TPDU{makeParts(number, 13, false)[2], makeParts(number, 12, true)[2], makeParts("+12025550124", 12, false)[2]} {
		if b, ok, err := c.Add(part); b != nil || ok || err == nil {
			t.Errorf("accepted mismatched fragment: %+v", part)
		}
	}
	clear(parts[1].UD)
	if b, ok, err := c.Add(parts[0]); b != nil || ok || err != nil {
		t.Fatal(b, ok, err)
	}
	if b, ok, err := c.Add(parts[2]); !bytes.Equal(b, raw) || !ok || err != nil {
		t.Fatal(len(b), ok, err)
	}
	if b, ok, err := c.Add(parts[0]); b != nil || ok || err != nil {
		t.Fatal(b, ok, err)
	}
	c.Reset()
	if b, ok, err := c.Add(parts[0]); b != nil || ok || err != nil {
		t.Fatal(b, ok, err)
	}
}

func TestDownloadDCS(t *testing.T) {
	packet := bytes.Repeat([]byte{0x4a}, 280)
	parts, err := Deliver(packet, Options{Originator: "+12025550123"})
	if err != nil {
		t.Fatal(err)
	}
	for _, dcs := range []byte{0x16, 0x56, 0xf6} {
		var c Collector
		for i, part := range parts {
			part.SetDCS(dcs)
			wire, err := part.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			p, err := ParseDeliver(wire)
			if err != nil || byte(p.DCS) != dcs {
				t.Fatalf("DCS %02x: %v", dcs, err)
			}
			if _, err := EnvelopeSMSPP(p, []byte{0x91, 0x21}); err != nil {
				t.Errorf("envelope DCS %02x: %v", dcs, err)
			}
			b, done, err := c.Add(p)
			if err != nil || done != (i == len(parts)-1) || done && !bytes.Equal(b, packet) {
				t.Errorf("collect DCS %02x part %d: complete=%v, err=%v", dcs, i, done, err)
			}
			parts[i] = p
		}
		if b, err := ExtractCommand(parts); err != nil || !bytes.Equal(b, packet) {
			t.Errorf("extract DCS %02x: %v", dcs, err)
		}
	}
	// Unclassified, compressed, wrong class, GSM default alphabet, UCS2.
	for _, dcs := range []byte{0x04, 0x36, 0x76, 0x15, 0xf7, 0xf2, 0x12, 0x1a} {
		p := parts[0]
		p.SetDCS(dcs)
		var c Collector
		if _, _, err := c.Add(p); !errors.Is(err, ErrSMS) {
			t.Errorf("DCS %02x: got %v, want ErrSMS", dcs, err)
		}
	}
}

func TestDuplicateSegments(t *testing.T) {
	packet := bytes.Repeat([]byte{0x89, 0x01}, 150)
	for _, wide := range []bool{false, true} {
		opts := Options{Originator: "+12025550123", Reference: 5, Ref16Bit: wide}
		parts, err := Deliver(packet, opts)
		if err != nil || len(parts) != 3 {
			t.Fatal(len(parts), err)
		}
		var c Collector
		for _, i := range []int{1, 1, 0, 0, 1} {
			p := parts[i]
			p.UD = bytes.Clone(p.UD)
			if b, ok, err := c.Add(p); b != nil || ok || err != nil {
				t.Fatalf("part %d: %x %t %v", i, b, ok, err)
			}
			clear(p.UD)
		}
		changed := parts[1]
		changed.UD = bytes.Clone(changed.UD)
		changed.UD[0] ^= 1
		header := parts[1]
		header.FirstOctet ^= 0x20 // TP-SRI, same user data
		dcs := parts[2]
		dcs.SetDCS(0x56)
		for _, bad := range []TPDU{changed, header, dcs} {
			if b, ok, err := c.Add(bad); b != nil || ok || !errors.Is(err, ErrSMS) {
				t.Errorf("conflicting fragment: %x %t %v", b, ok, err)
			}
			if _, err := ExtractCommand(append(slices.Clone(parts), bad)); !errors.Is(err, ErrSMS) {
				t.Errorf("batch conflict: %v", err)
			}
		}
		if b, ok, err := c.Add(parts[2]); !bytes.Equal(b, packet) || !ok || err != nil {
			t.Fatalf("after conflict: %x %t %v", b, ok, err)
		}
		batch := append(slices.Repeat(parts[1:2], 255), parts[2], parts[0])
		if b, err := ExtractCommand(batch); !bytes.Equal(b, packet) || err != nil {
			t.Errorf("retransmissions: %x %v", b, err)
		}
		if _, err := ExtractCommand(batch[:len(batch)-1]); !errors.Is(err, ErrSMS) {
			t.Errorf("missing segment: %v", err)
		}
		for _, missing := range []bool{false, true} {
			opts.MissingUDHI = missing
			mo, err := Submit(packet, opts)
			if err != nil {
				t.Fatal(err)
			}
			mo = append(mo, mo[0])
			if b, err := ExtractPoRFromSubmit(mo); err != nil || !bytes.Equal(b, packet) {
				t.Errorf("submit: %x %v", b, err)
			}
			mo[0].MR++
			if _, err := ExtractPoRFromSubmit(mo); !errors.Is(err, ErrSMS) {
				t.Errorf("conflicting submit: %v", err)
			}
		}
	}
}

// TS 31.115 §§4.1, 4.3, 4.5 permit either IE order and a missing
// TP-UDHI on a UICC-originated response. Check the actual binary TPDUs.
func FuzzMultipartReceipt(f *testing.F) {
	for i := range 8 {
		f.Add(byte(i), uint16(138+i*133), []byte{0, 0x71, 0xff})
	}
	f.Fuzz(func(t *testing.T, mode byte, size uint16, pattern []byte) {
		if len(pattern) == 0 || len(pattern) > 1024 {
			return
		}
		n := 138 + int(size)%4096
		data := bytes.Repeat(pattern, n/len(pattern)+1)[:n]
		opts := Options{Destination: "+12025550123", Reference: 42, Ref16Bit: mode&1 != 0, MissingUDHI: mode&2 != 0, MR: 254}
		if opts.Ref16Bit {
			opts.Reference = 0xabcd
		}
		parts, err := Submit(data, opts)
		if err != nil || len(parts) < 2 {
			t.Fatal(len(parts), err)
		}
		if mode&4 != 0 && !opts.MissingUDHI {
			slices.Reverse(parts[0].UDH)
		}
		for i := range parts {
			raw, err := parts[i].MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			parts[i], err = ParseSubmit(raw)
			if err != nil || parts[i].MR != opts.MR+byte(i) {
				t.Fatal(i, err)
			}
		}
		slices.Reverse(parts)
		parts = append(parts, parts[0])
		got, err := ExtractPoRFromSubmit(parts)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("mode %d, %d segments: %v", mode, len(parts), err)
		}
	})
}

// TS 31.115 §§4.1, 4.3. CPI has a zero-length value in either position.
// The UDH length must include both complete information elements.
func TestCommandHeaderOrder(t *testing.T) {
	packet := bytes.Repeat([]byte{0x5a}, 300)
	for _, wide := range []bool{false, true} {
		parts, err := Deliver(packet, Options{Originator: "+12025550123", Reference: 42, Ref16Bit: wide})
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			slices.Reverse(parts[0].UDH)
			raw, err := parts[0].MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			parts[0], err = ParseDeliver(raw)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := ExtractCommand(parts); err != nil || !bytes.Equal(got, packet) {
				t.Fatalf("UDH %x: %v", parts[0].UDH, err)
			}
			udh, err := parts[0].UDH.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			offset := len(raw) - len(parts[0].UD) - len(udh)
			for _, index := range []int{0, bytes.Index(udh, []byte{CommandIE, 0}) + 1} {
				bad := bytes.Clone(raw)
				if index == 0 {
					bad[offset]--
				} else {
					bad[offset+index] = 1
				}
				p, err := ParseDeliver(bad)
				if err == nil {
					if _, err := ExtractCommand(append([]TPDU{p}, parts[1:]...)); err == nil {
						t.Fatalf("accepted malformed UDH %x", bad[offset:offset+len(udh)])
					}
				}
			}
		}
	}
}

func TestSubmitAddress(t *testing.T) {
	packet := bytes.Repeat([]byte{0x5a}, 200)
	makeParts := func(number string) []TPDU {
		t.Helper()
		parts, err := Submit(packet, Options{Destination: number, Reference: 42})
		if err != nil {
			t.Fatal(err)
		}
		return parts
	}
	parts := makeParts("+12025550123")
	raw, err := parts[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	parts[0], err = ParseSubmit(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ExtractPoRFromSubmit(parts); err != nil || !bytes.Equal(got, packet) {
		t.Errorf("mixed generated and parsed segments: %v", err)
	}
	parts[1] = makeParts("+12025550124")[1]
	if _, err := ExtractPoRFromSubmit(parts); !errors.Is(err, ErrSMS) {
		t.Fatal("mixed destinations", err)
	}
}

package smspp

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gomaja-labs/go-ota/scp80"
)

// Keep the optional oracle outside the module graph. Only synthetic,
// clear packets and bare error receipts are passed to the structural
// decoder. It recomputes lengths and checks each decoded field.
const oracle = `
import sys
sys.path.insert(0,sys.argv[1])
from pycrate_mobile.TS31115 import PacketCmdSMSPP,PacketRespSMSPP
response = sys.argv[2] == "response"
status = int(sys.argv[5]) if len(sys.argv) > 5 else 0
tag_length = 0 if status else 8
wire = bytes.fromhex(sys.argv[3])
body = bytes.fromhex(sys.argv[4])
p = PacketRespSMSPP() if response else PacketCmdSMSPP()
p.from_bytes(wire)
assert p[0]() == len(wire)-2
assert p[1]() == (10 if response else 13) + tag_length
assert p['TAR']() == 0xb00120
assert p['CNTR']() == (0 if status else 0x0102030405)
assert p['PCNTR']() == 0
assert p['Data']() == body
assert p['IntegrityCheck']() == wire[3+p[1]()-tag_length:3+p[1]()]
if response:
    assert p['Status']() == status
else:
    assert p['SPI'].to_bytes() == bytes.fromhex('1209')
    assert p['KIc'].to_bytes() == b'\x00'
    assert p['KID'].to_bytes() == b'\x12'
p[0].set_val(None)
p[1].set_val(None)
assert p.to_bytes() == wire
`

func TestPycrateSMSPP(t *testing.T) {
	dir := os.Getenv("PYCRATE_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "pycrate")
	}
	if _, err := os.Stat(filepath.Join(dir, "pycrate_mobile", "TS31115.py")); err != nil {
		if os.Getenv("PYCRATE_DIR") != "" || os.Getenv("OTA_REQUIRE_PYCRATE") == "1" {
			t.Fatal(err)
		}
		t.Skip("set PYCRATE_DIR to the pycrate checkout for the differential test")
	}
	c, err := scp80.NewAES(nil, bytes.Repeat([]byte{0x41}, 16))
	if err != nil {
		t.Fatal(err)
	}
	h := scp80.Header{SPI: scp80.SPI{0x12, 9}, KID: 0x12, TAR: 0xb00120, CNTR: 0x0102030405}
	for _, code := range []scp80.Status{1, 5, 6, 9, 10} {
		t.Run(fmt.Sprintf("bare-%02x", code), func(t *testing.T) {
			sent := h
			sent.KIc = 0x12
			sent.SPI = scp80.SPI{0x16, 0x19}
			b, err := scp80.SealResponse(sent, code, nil, nil, scp80.SMSPP)
			if err != nil {
				t.Fatal(err)
			}
			run := exec.CommandContext(t.Context(), "python3", "-B", "-E", "-c", oracle, dir, "response", hex.EncodeToString(b), "", fmt.Sprint(code))
			if out, err := run.CombinedOutput(); err != nil {
				t.Fatalf("TS31115: %v\n%s", err, out)
			}
		})
	}
	for _, n := range []int{1, 3} {
		for _, kind := range []string{"command", "response"} {
			t.Run(fmt.Sprintf("%s/%d", kind, n), func(t *testing.T) {
				data := bytes.Repeat([]byte{0x61, 0xff, 0x1b, 0x00}, map[int]int{1: 8, 3: 75}[n])
				var want, got []byte
				var parts []TPDU
				var err error
				if kind == "command" {
					want, err = scp80.SealCommand(h, data, c, scp80.SMSPP)
					if err != nil {
						t.Fatal(err)
					}
					parts, err = Deliver(want, Options{Originator: "+12025550123"})
				} else {
					want, err = scp80.SealResponse(h, scp80.OK, data, c, scp80.SMSPP)
					if err != nil {
						t.Fatal(err)
					}
					parts, err = Submit(want, Options{Destination: "+12025550123", MissingUDHI: true})
				}
				if err != nil || len(parts) != n {
					t.Fatal(len(parts), err)
				}
				for i, p := range parts {
					b, err := p.MarshalBinary()
					if err != nil {
						t.Fatal(err)
					}
					if kind == "command" {
						parts[i], err = ParseDeliver(b)
					} else {
						parts[i], err = ParseSubmit(b)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				slices.Reverse(parts)
				if kind == "command" {
					got, err = ExtractCommand(parts)
				} else {
					got, err = ExtractPoRFromSubmit(parts)
				}
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("reassembly", err)
				}
				run := exec.CommandContext(t.Context(), "python3", "-B", "-E", "-c", oracle, dir, kind, hex.EncodeToString(got), hex.EncodeToString(data))
				if out, err := run.CombinedOutput(); err != nil {
					t.Fatalf("TS31115: %v\n%s", err, out)
				}
			})
		}
	}
}

func FuzzSMSPP(f *testing.F) {
	parts, err := Deliver(bytes.Repeat([]byte{4}, 300), Options{Originator: "+12025550123"})
	if err != nil {
		f.Fatal(err)
	}
	for i, p := range parts {
		p.SetDCS([]byte{0x16, 0x56, 0xf6}[i])
		b, err := p.MarshalBinary()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{0, 0xd5, 7, 0x7f, 0xf6, 4, 2, 0x71, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, err := ParseDeliver(b); err == nil {
			_, _ = ExtractCommand([]TPDU{p})
			_, _ = EnvelopeSMSPP(p, nil)
			var c Collector
			if _, complete, err := c.Add(p); err == nil && !complete {
				if raw, ok, err := c.Add(p); err != nil || ok || raw != nil {
					t.Fatalf("retransmission changed collector state: %t, %v", ok, err)
				}
			}
		}
		if p, err := ParseSubmit(b); err == nil {
			_, _ = ExtractPoRFromSubmit([]TPDU{p})
		}
		for _, negative := range []bool{false, true} {
			if p, err := ParseReport(b, negative); err == nil {
				_, _ = ExtractPoRFromDeliverReport(p)
			}
		}
	})
}

// Exercise both concatenation reference widths (3GPP TS 23.040 V20.1.0
// §§9.2.3.24.1, 9.2.3.24.8), including reordering and retransmissions.
func FuzzSMSPPMultipart(f *testing.F) {
	f.Add(bytes.Repeat([]byte{1, 2, 3}, 46), []byte{1, 1, 0}, false)
	f.Add(bytes.Repeat([]byte{0, 1, 2, 3, 4}, 80), []byte{2, 0, 2, 1}, true)
	f.Fuzz(func(t *testing.T, data, order []byte, wide bool) {
		if len(data) < 138 || len(data) > 255*133-2 {
			return
		}
		opts := Options{Originator: "+12025550123", Reference: 42, Ref16Bit: wide}
		if wide {
			opts.Reference = 0x1234
		}
		parts, err := Deliver(data, opts)
		if err != nil || len(parts) < 2 {
			t.Fatalf("got %d parts: %v", len(parts), err)
		}
		var c Collector
		seen := make([]bool, len(parts))
		remaining := len(parts)
		add := func(i int) {
			if !seen[i] {
				seen[i] = true
				remaining--
			}
			got, complete, err := c.Add(parts[i])
			if err != nil || complete != (remaining == 0) || !complete && got != nil {
				t.Fatalf("part %d, %d missing: complete=%t, %v", i, remaining, complete, err)
			}
			if complete && !bytes.Equal(got, data) {
				t.Fatalf("reassembled %d bytes, want original %d bytes", len(got), len(data))
			}
		}
		for _, x := range order[:min(len(order), 2*len(parts))] {
			add(int(x) % len(parts))
			if remaining == 0 {
				return
			}
		}
		// Always reach completion, even when the fuzzed order omits parts.
		for i := range parts {
			if !seen[i] {
				add(i)
			}
		}
	})
}

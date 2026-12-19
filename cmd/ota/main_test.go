package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gomaja-labs/go-ota/smspp"
)

func invoke(t *testing.T, input string, args ...string) string {
	t.Helper()
	var output strings.Builder
	if err := run(args, strings.NewReader(input), &output); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	return strings.TrimSpace(output.String())
}

func synthetic(t *testing.T) {
	t.Helper()
	t.Setenv("OTA_KIC_KEY", strings.Repeat("10", 16))
	t.Setenv("OTA_KID_KEY", strings.Repeat("20", 16))
}

func TestCommandAndReceipt(t *testing.T) {
	synthetic(t)
	for _, binding := range []string{"smspp", "generic"} {
		command := invoke(t, "AA 07 22 05 00 B0 00 00 01", "seal", "command", "-binding", binding, "-tar", "b00140", "-cntr", "a")
		data := invoke(t, command, "open", "command", "-raw", "-binding", binding)
		if data != "aa07220500b0000001" {
			t.Fatal(data)
		}
		opened := invoke(t, "", "open", "command", "-binding", binding, command)
		if !strings.Contains(opened, `"authenticated":true`) || !strings.Contains(opened, `"cntr":"000000000A"`) {
			t.Fatal(opened)
		}
		receipt := invoke(t, "", "seal", "por", "-binding", binding, "-sent", command, "ab088001012303079000")
		got := invoke(t, "", "open", "por", "-binding", binding, "-sent", command, receipt)
		if !strings.Contains(got, `"data":"ab088001012303079000"`) {
			t.Fatal(got)
		}
		bare := invoke(t, "", "seal", "por", "-binding", binding, "-sent", command, "-status", "06")
		got = invoke(t, "", "open", "por", "-binding", binding, "-sent", command, bare)
		if !strings.Contains(got, `"authenticated":false`) || !strings.Contains(got, `"status":"06"`) {
			t.Fatal(got)
		}
	}
}

func TestBearers(t *testing.T) {
	synthetic(t)
	sent := invoke(t, "", "seal", "command", "-tar", "b00140", "-cntr", "1", strings.Repeat("32", 293))
	por := invoke(t, "", "seal", "por", "-sent", sent, "abcd")
	for _, kind := range []string{"ack", "error", "submit", "deliver"} {
		args := []string{"seal", kind}
		input := por
		if kind == "deliver" {
			input = sent
		} else {
			args = append(args, "-missing-udhi")
		}
		if kind == "deliver" || kind == "submit" {
			args = append(args, "-address", "+12025550123", "-ref16")
		}
		trace := invoke(t, input, args...)
		got := invoke(t, trace, "dissect", kind, "-raw")
		if got != input || !json.Valid([]byte(invoke(t, trace, "dissect", kind))) {
			t.Fatalf("%s reassembly", kind)
		}
		if kind == "deliver" {
			first, _, _ := strings.Cut(trace, "\n")
			wire, err := hex.DecodeString(first)
			if err != nil {
				t.Fatal(err)
			}
			part, err := smspp.ParseDeliver(wire)
			if err != nil {
				t.Fatal(err)
			}
			a, err := smspp.EnvelopeSMSPP(part, nil)
			if err != nil {
				t.Fatal(err)
			}
			b, err := a.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(invoke(t, hex.EncodeToString(b), "dissect", "envelope"), first) {
				t.Fatal("missing TPDU")
			}
		}
	}
}

func TestDissect(t *testing.T) {
	for _, test := range []struct{ kind, trace, want string }{
		{"rfm", "aa07220500b0000001", "READ BINARY"},
		{"ram", "ae80220580ca00e0000000", "GET DATA"},
		{"rfm-response", "ab088001012303079000", `"sw":"9000"`},
		{"push", "8100", `"URI"`},
		{"push", "80ec0101028100", `"request":1`},
		{"scp81", hex.EncodeToString([]byte("HTTP/1.1 204 No Content\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n\r\n")), `"code":204`},
	} {
		got := invoke(t, test.trace, "dissect", test.kind)
		if !strings.Contains(got, test.want) {
			t.Fatal(got)
		}
	}
	if !strings.Contains(invoke(t, "", "-h"), "dissect") {
		t.Fatal("no help")
	}
}

func TestInvalidInput(t *testing.T) {
	synthetic(t)
	for _, arg := range []string{"seal command -cntr 1 00", "seal command -tar 1000000 -cntr 1 00", "seal command -tar 11 -cntr 10000000000 00", "open command 0g", "open command 1234", "dissect rfm ff", "dissect scp81 30", "dissect por 02", "seal submit ff", "dissect error 01", "open por -sent 00 00", "x y 00"} {
		var out strings.Builder
		if err := run(strings.Fields(arg), strings.NewReader(""), &out); err == nil {
			t.Fatal("accepted", arg)
		}
	}
}

package push

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/ctlv"
)

func TestTrigger(t *testing.T) {
	p := CardProfile{Version: AmendBv113}
	trigger := Trigger{Security: &Security{Identity: "abc", KeyVersion: 0x40, KeyID: 1}, Host: "ras", AgentID: "id", URI: "/a"}
	raw, err := trigger.Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := hex.DecodeString("811a8318850703616263024001890d8a037261738b0269648c022f61")
	if !bytes.Equal(raw, expected) {
		t.Fatalf("%x", raw)
	}
	got, err := Parse(raw, p)
	if err != nil || *got.Security != *trigger.Security || got.AgentID != "id" || got.Host != "ras" || got.URI != "/a" {
		t.Fatal(got, err)
	}
	c, err := PushCommand(OpenBIP, raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.MarshalBinary()
	if err != nil || !bytes.Equal(b[:5], []byte{0x80, 0xec, 1, 1, byte(len(raw))}) {
		t.Fatal(c, err)
	}
	if _, err := ParseCommand(b); err != nil {
		t.Fatal(err)
	}
	trigger.DNS = &DNS{FQDN: "ras.example", Connection: []ctlv.TLV{{Tag: cat.TagTransport, Value: []byte{1, 0, 53}}}}
	if b, err = trigger.Encode(p); err == nil || len(b) != 0 {
		t.Fatal("DNS leaked to 1.1.3")
	}
	modern := CardProfile{Version: AmendBv12}
	b, err = trigger.Encode(modern)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte{0xd6, 13, 3, 'r', 'a', 's', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}) {
		t.Fatalf("%x", b)
	}
	if _, err = Parse(b, p); err == nil {
		t.Fatal("legacy accepted DNS")
	}
	got, err = Parse(b, modern)
	if err != nil || got.DNS.FQDN != "ras.example" || len(got.DNS.Connection) != 1 {
		t.Fatal(got, err)
	}
}
func TestBIPRetry(t *testing.T) {
	params, err := Connection(cat.OpenOptions{Bearer: []byte{3}, BufferSize: 1024, Protocol: cat.TCPRemote, Port: 443, Destination: netip.MustParseAddr("192.0.2.1")})
	if err != nil {
		t.Fatal(err)
	}
	p := CardProfile{}
	v := Trigger{Connection: params, Retry: &Retry{Count: 3, Delay: 61 * time.Second, Report: []byte{1}}}
	b, err := v.Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(b, p)
	if err != nil || got.Retry.Delay != v.Retry.Delay || got.Retry.Count != 3 || len(got.Connection) != len(params) {
		t.Fatal(got, err)
	}
	for _, x := range []Trigger{{URI: "other"}, {Host: "a\r\nb"}, {DNS: &DNS{FQDN: "a..test"}}, {DNS: &DNS{FQDN: "."}}, {Retry: &Retry{Delay: -1}}, {Security: &Security{Identity: "", KeyID: 1}}} {
		if _, err = x.Encode(CardProfile{Version: AmendBv12}); err == nil {
			t.Fatal(x)
		}
	}
	for _, s := range []string{"", "810183", "81028300", "810483028500", "81088306840101840102", "8105b303d60100", "8107830589038a01ff", "8100ff"} {
		x, _ := hex.DecodeString(s)
		if _, err := Parse(x, CardProfile{Version: AmendBv12}); err == nil {
			t.Fatalf("%x", x)
		}
	}
}
func FuzzPush(f *testing.F) {
	f.Add([]byte{0x81, 0})
	f.Add([]byte{0x81, 7, 0xb3, 5, 0xd6, 3, 1, 'a', 0})
	f.Add([]byte{0x80, 0xec, 1, 1, 2, 0x81, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseCommand(b)
		for _, p := range []CardProfile{{}, {Version: AmendBv12}} {
			if v, err := Parse(b, p); err == nil {
				raw, err := v.Encode(p)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = Parse(raw, p); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}

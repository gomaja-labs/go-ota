package scp81

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/gomaja-labs/go-uicc/aid"
)

const initial = "POST /a HTTP/1.1\r\nHost: ras.example\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\nX-Admin-From: test\r\n"
const reply = "HTTP/1.1 200 OK\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
const done = "HTTP/1.1 204 No Content\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
const ramType = "Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n"
const resultType = "Content-Type: application/vnd.globalplatform.card-content-mgt-response;version=1.0\r\nX-Admin-Script-Status: ok\r\n"

func TestHeaders(t *testing.T) {
	for _, v := range []struct {
		m    Message
		wire string
	}{
		{Message{Host: "ras.example", URI: "/a", From: "test"}, initial + "\r\n"},
		{Message{Code: 204}, done + "\r\n"},
		{Message{Code: 100}, "HTTP/1.1 100 Continue\r\n\r\n"},
		{Message{Code: 200, Kind: RAM, Body: []byte("abc")}, reply + ramType + "Content-Length: 3\r\n\r\nabc"},
		{Message{Code: 200, Kind: RFM, Target: aid.USIM, Body: []byte("abc"), Chunked: true}, reply + "X-Admin-Targeted-Application: //aid/A000000087/1002\r\nContent-Type: application/vnd.etsi.scp.command-data;version=1.0\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"},
	} {
		wire, err := v.m.MarshalBinary()
		if err != nil || string(wire) != v.wire {
			t.Fatalf("%q %v", wire, err)
		}
		for i := range wire {
			if _, _, err := Decode(wire[:i]); !errors.Is(err, ErrNeedMore) {
				t.Fatalf("prefix %d of %q: %v", i, wire, err)
			}
		}
		got, n, err := Decode(append(wire, wire...))
		if err != nil || n != len(wire) || got.Code != v.m.Code || !bytes.Equal(got.Body, v.m.Body) || got.Kind != v.m.Kind {
			t.Fatal(got, n, err)
		}
	}
}

func TestFraming(t *testing.T) {
	for _, bad := range []string{
		initial + "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
		initial + "Content-Length: 0\r\nContent-Length: 0\r\n\r\n",
		initial + "Transfer-Encoding: gzip, chunked\r\n\r\n",
		initial + "Content-Length: -1\r\n\r\n", initial + "Content-Length: 18446744073709551616\r\n\r\n",
		initial + "Host: b\r\n\r\n", initial + "Expect: surprise\r\n\r\n",
		initial + "X-Test : value\r\n\r\n", initial + " broken\r\n\r\n",
		initial + "X-Foo: a\x00b\r\n\r\n", initial + "Upgrade: websocket\r\n\r\n",
		strings.Replace(initial, "HTTP/1.1", "HTTP/1.0", 1) + "\r\n",
		strings.Replace(initial, "/a", "/a#x", 1) + "\r\n",
		strings.Replace(initial, "/a", "/a%zz", 1) + "\r\n",
		strings.Replace(initial, "Host: ras.example\r\n", "", 1) + "\r\n",
		strings.Replace(initial, "ras.example", "bad:port", 1) + "\r\n",
		strings.Replace(initial, "X-Admin-Protocol", "X-Admin-Protcol", 1) + "\r\n",
		initial + "X-Admin-Resume: false\r\n\r\n",
		done + "Content-Length: 0\r\n\r\n", done + "Transfer-Encoding: chunked\r\n\r\n", done + ramType + "\r\n",
		reply + ramType + "\r\n", reply + ramType + "Content-Length: 0\r\n\r\n",
		reply + ramType + "X-Admin-Targeted-Application: //aid/123/01\r\nContent-Length: 1\r\n\r\nx",
		reply + "Content-Length: 1\r\n\r\nx",
		initial + resultType + "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nx",
	} {
		if _, _, err := Decode([]byte(bad)); err == nil || errors.Is(err, ErrNeedMore) {
			t.Fatalf("invalid %q: %v", bad, err)
		}
	}
	for _, raw := range []string{"a\nb", "x\r\ny", "a b", "a:", "@a", "[::1", "foo/bar"} {
		if _, err := (Message{URI: "/", Host: raw, From: "a"}).MarshalBinary(); err == nil {
			t.Fatal(raw)
		}
	}
}

func TestChunks(t *testing.T) {
	base := reply + ramType + "Transfer-Encoding: chunked\r\n\r\n"
	for _, end := range []string{"1\r\na\r\n2\r\nbc\r\n0\r\n\r\n", "03;foo=bar;sig=\"a;b\"\r\nabc\r\n00\r\nExtra: x\r\n\r\n"} {
		wire := []byte(base + end)
		d := Decoder{}
		for i, v := range wire {
			m, err := d.Feed([]byte{v})
			if i == len(wire)-1 {
				if err != nil || string(m.Body) != "abc" {
					t.Fatal(m, err)
				}
			} else if !errors.Is(err, ErrNeedMore) {
				t.Fatal(i, err)
			}
		}
	}
	for _, bad := range []string{"g\r\n", "+1\r\n", "1;\r\n", "1;x=\r\n", "1\r\naXX", "FFFFFFFFFFFFFFFFF\r\n", "1\r\na\r\n0\r\nHost: evil\r\n\r\n", "0\r\n\r\n"} {
		if _, _, err := Decode([]byte(base + bad)); err == nil || errors.Is(err, ErrNeedMore) {
			t.Fatal(bad, err)
		}
	}
}

func TestTargetsAndResults(t *testing.T) {
	for _, id := range []aid.AID{aid.USIM, aid.ISDR, "\x00\x01\x02\x03\x04"} {
		target, err := Target(id)
		if err != nil {
			t.Fatal(err)
		}
		x, err := ParseTarget(target)
		if err != nil || x != id {
			t.Fatal(target, x, err)
		}
	}
	m := Message{Host: "[::1]:443", URI: "/a?x=3", From: "test", Kind: RFM, Body: []byte{0xaf, 0x80, 0, 0}, ScriptStatus: Delivered, Resume: true, ExpectContinue: true}
	raw, err := m.MarshalBinary()
	if err != nil || !bytes.Contains(raw, []byte("application/vnd.etsi.scp.response-data;version=1.0")) {
		t.Fatalf("%q %v", raw, err)
	}
	got, _, err := Decode(raw)
	if err != nil || !got.Resume || !got.ExpectContinue || got.Kind != RFM {
		t.Fatal(got, err)
	}
	compat := Profile{LegacyRFMResponse: true}
	b, err := compat.Marshal(m)
	if err != nil || !bytes.Contains(b, []byte("command-data-response;version=1.0")) {
		t.Fatal(err)
	}
	if _, _, err = Decode(b); err == nil {
		t.Fatal("unconfigured spelling")
	}
	if _, err = compat.Parse(b); err != nil {
		t.Fatal(err)
	}
}

func TestRFMTargetRequired(t *testing.T) {
	m := Message{Code: 200, Kind: RFM, Body: []byte("abc")}
	if _, err := m.MarshalBinary(); err == nil {
		t.Fatal("missing RFM target on send")
	}
	raw := reply + "Content-Type: " + RFMCommand + "\r\nContent-Length: 3\r\n\r\nabc"
	if _, _, err := Decode([]byte(raw)); err == nil {
		t.Fatal("missing RFM target on receive")
	}
}

func TestISDR(t *testing.T) {
	const eid = "89001012012341234012345678901224"
	from, err := ISDRFrom(eid)
	if err != nil || from != "//se-id/eid/89001012012341234012345678901224;//aa-id/aid/A000000559/1010FFFFFFFF8900000100" {
		t.Fatal(from, err)
	}
	id, err := ISDRIdentity(eid, 1, 0x40)
	if err != nil || id != "8001028110890010120123412340123456789012244F10A0000005591010FFFFFFFF8900000100820101830140" {
		t.Fatal(id, err)
	}
	for _, bad := range []string{"", eid[1:], eid + "1", "z" + eid[1:]} {
		if _, err := ISDRFrom(bad); err == nil {
			t.Fatal(bad)
		}
		if _, err := ISDRIdentity(bad, 1, 0x40); err == nil {
			t.Fatal(bad)
		}
	}
	if _, err := ISDRIdentity(eid, 1, 0x50); err == nil {
		t.Fatal("wrong version")
	}
	p := Profile{SGP02: true}
	if _, err = p.Marshal(Message{Host: "ras", URI: "/", From: "card"}); err == nil {
		t.Fatal("non-ISD-R agent")
	}
	if _, err = p.Parse([]byte(reply + ramType + "Content-Length: 4\r\n\r\n\xae\x80\x00\x00")); err == nil {
		t.Fatal("length-framed script")
	}
	if _, err = p.Marshal(Message{Code: 200, Kind: RAM, Body: []byte{0xaa, 3, 0x81, 1, 0x82}}); err == nil {
		t.Fatal("definite script")
	}
}

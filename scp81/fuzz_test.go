package scp81

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

func FuzzHTTP(f *testing.F) {
	for _, s := range []string{hintsReply + done + "\r\n", continueReply, "HTTP/1.1 199 \r\n\r\n", initial + "\r\n", done + "\r\n", reply + ramType + "Content-Length: 1\r\n\r\na", initial + resultType + "Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\n\r\n", reply + ramType + "Transfer-Encoding: chunked\r\n\r\na;ext=x\r\n0123456789\r\n0\r\nFoo: b\r\n\r\n"} {
		f.Add([]byte(s), uint16(4))
	}
	f.Fuzz(func(t *testing.T, b []byte, split uint16) {
		if len(b) > 1<<17 {
			return
		}
		want, n, err := Decode(b)
		d := Decoder{}
		mid := min(len(b), int(split))
		got, fragmentErr := d.Feed(b[:mid])
		if errors.Is(fragmentErr, ErrContinue) || errors.Is(fragmentErr, ErrNeedMore) {
			got, fragmentErr = d.Feed(b[mid:])
		}
		if (err == nil) != (fragmentErr == nil) {
			t.Fatalf("fragmentation at %d: %v vs %v", mid, err, fragmentErr)
		}
		if err != nil {
			return
		}
		if !reflect.DeepEqual(got, want) || n <= 0 || n > len(b) {
			t.Fatal("stream and whole-message decoders disagree")
		}
		wire, err := got.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		again, err := (Profile{}).Parse(wire)
		if err != nil || !bytes.Equal(again.Body, want.Body) || !reflect.DeepEqual(again, want) {
			t.Fatalf("round trip: %v", err)
		}
	})
}

// Amendment B §§3.4.1–2. A valid POST or reply must survive a split
// inside any header, chunk or entity without consuming the next frame.
func FuzzAdminExchange(f *testing.F) {
	for i := range 8 {
		f.Add(byte(i), uint16(32*i), []byte{0x80, 1, 1})
	}
	f.Fuzz(func(t *testing.T, mode byte, split uint16, body []byte) {
		if len(body) < 1 || len(body) > 8192 {
			return
		}
		m := Message{Kind: RAM, Body: body, Chunked: mode&1 != 0}
		if mode&2 != 0 {
			m.Kind = RFM
		}
		if mode&4 != 0 {
			m.Code, m.NextURI = 200, "/result"
			m.Target = "\xf0\x00\x00\x00\x01"
		} else {
			m.Host, m.URI, m.From = "ras.example", "/result", "test"
			m.ScriptStatus, m.Resume, m.ExpectContinue = Delivered, mode&8 != 0, mode&16 != 0
		}
		p := Profile{ChunkSize: 1 + int(mode>>3), MaxBody: len(body)}
		wire, err := p.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		mid := int(split) % (len(wire) + 1)
		d := Decoder{Profile: p}
		got, err := d.Feed(wire[:mid])
		if mid < len(wire) {
			if !errors.Is(err, ErrNeedMore) && !errors.Is(err, ErrContinue) {
				t.Fatal(mid, err)
			}
			got, err = d.Feed(append(bytes.Clone(wire[mid:]), done+"\r\n"...))
			if d.Buffered() != len(done)+2 {
				t.Fatal(d.Buffered(), err)
			}
		}
		if err != nil || !reflect.DeepEqual(got, m) {
			t.Fatalf("mode %d split %d: %v", mode, mid, err)
		}
	})
}

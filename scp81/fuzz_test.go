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

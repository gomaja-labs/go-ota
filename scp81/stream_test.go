package scp81

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A sans-I/O server needs the fields to decide whether to accept the body.
func TestContinueHeaders(t *testing.T) {
	for _, framing := range []struct{ header, data string }{
		{"Content-Length: 3", "abc"},
		{"Transfer-Encoding: chunked", "3\r\nabc\r\n0\r\n\r\n"},
	} {
		raw := initial + resultType + "Expect: 100-continue\r\n" + framing.header + "\r\n\r\n"
		var d Decoder
		m, err := d.Feed([]byte(raw))
		if !errors.Is(err, ErrContinue) || m.URI != "/a" || m.From != "test" || !m.ExpectContinue || m.Kind != RAM || len(m.Body) != 0 {
			t.Errorf("preflight %+v, %v", m, err)
		}
		if _, err = d.Feed(nil); !errors.Is(err, ErrNeedMore) {
			t.Fatal("second Continue", err)
		}
		m, err = d.Feed([]byte(framing.data + done + "\r\n"))
		if err != nil || string(m.Body) != "abc" || d.Buffered() != len(done)+2 {
			t.Fatal(m, err, d.Buffered())
		}
		m, err = d.Feed(nil)
		if err != nil || m.Code != 204 || d.Buffered() != 0 {
			t.Fatal(m, err)
		}
	}
}

func TestControlFieldGrammar(t *testing.T) {
	for _, bad := range []string{
		initial + "Connection: cloſe\r\n\r\n",
		initial + "Connection: Keep-alive\r\n\r\n",
		reply + ramType + "Transfer-Encoding: chunKed\r\n\r\n1\r\na\r\n0\r\n\r\n",
		reply + strings.Replace(ramType, "version", "verſion", 1) + "Content-Length: 1\r\n\r\nx",
		done + "Connection: close\r\nX-Admin-Next-URI: /again\r\n\r\n",
		"HTTP/1.1 100 Continue\r\nConnection: close\r\n\r\n",
	} {
		if _, err := (Profile{}).Parse([]byte(bad)); !errors.Is(err, ErrHTTP) {
			t.Errorf("accepted %q: %v", bad, err)
		}
	}
	// RFC 9110 §5.5 allows opaque obs-text in an unrelated field.
	if _, err := (Profile{}).Parse([]byte(initial + "X-Private: \x80\xff\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
}

func TestDecoderLimits(t *testing.T) {
	p := Profile{MaxBody: 3}
	for _, wire := range []string{
		strings.Repeat("x", maxHead),
		reply + ramType + "Content-Length: 4\r\n\r\n",
		reply + ramType + "Transfer-Encoding: chunked\r\n\r\n2\r\n12\r\n2\r\n",
		reply + ramType + "Transfer-Encoding: chunked\r\n\r\n1;" + strings.Repeat("a", 8192),
	} {
		d := Decoder{Profile: p}
		if _, err := d.Feed([]byte(wire)); !errors.Is(err, ErrLimit) {
			t.Fatal(err)
		}
		if _, err := d.Feed([]byte(done + "\r\n")); !errors.Is(err, ErrLimit) {
			t.Fatal("failed stream reused", err)
		}
	}
	if _, err := p.Marshal(Message{Code: 200, Kind: RAM, Body: []byte("four")}); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
}

func TestSessionClose(t *testing.T) {
	for _, next := range []string{"", "/another"} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		server, client := net.Pipe()
		finished := make(chan error, 1)
		go func() {
			err := Serve(ctx, server, Principal{Identity: "synthetic"}, func(context.Context, Principal, Message) (Message, error) {
				return Message{Code: 204, NextURI: next}, nil
			})
			_ = server.Close()
			finished <- err
		}()
		if _, err := io.WriteString(client, initial+"Connection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		wire, e := io.ReadAll(client)
		err := <-finished
		_ = client.Close()
		cancel()
		if e != nil || !strings.Contains(string(wire), "Connection: close\r\n") || strings.Contains(string(wire), "Next-URI") {
			t.Fatalf("%q %v", wire, e)
		}
		if next == "" && (err != nil || !strings.HasPrefix(string(wire), done)) || next != "" && (!errors.Is(err, ErrSession) || !strings.HasPrefix(string(wire), "HTTP/1.1 500")) {
			t.Fatal(string(wire), err)
		}
	}
}

package scp81

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	tlspsk "github.com/gomaja-labs/go-tls-psk"
)

const (
	continueReply = "HTTP/1.1 100 Continue\r\n\r\n"
	hintsReply    = "HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n"
)

func TestInterimFraming(t *testing.T) {
	for code := 100; code <= 199; code++ {
		h := fmt.Sprintf("HTTP/1.1 %d Interim\r\n", code)
		wire := h + "X-Notice: progress\r\n\r\n"
		tail := done + "\r\n"
		m, n, err := Decode([]byte(wire + tail))
		if err != nil || m.Code != code || n != len(wire) || len(m.Body) != 0 {
			t.Fatalf("%d: %+v consumed %d, %v", code, m, n, err)
		}
		b, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		again, err := (Profile{}).Parse(b)
		if err != nil || again.Code != code || len(again.Body) != 0 {
			t.Fatalf("%q %v", b, err)
		}
		for _, field := range []string{
			"Content-Length: 0", "Content-Length: 4", "Transfer-Encoding: chunked",
			"X-Admin-Next-URI: /bad", "X-Admin-Protocol: " + Protocol,
			"Connection: close", "Upgrade: test", "Content-Type: " + RAMCommand,
		} {
			if _, _, err := Decode([]byte(h + field + "\r\n\r\n")); !errors.Is(err, ErrHTTP) {
				t.Fatalf("status %d accepted %s: %v", code, field, err)
			}
		}
		for _, invalid := range []Message{{Code: code, Kind: RAM, Body: []byte("x")}, {Code: code, NextURI: "/next"}, {Code: code, Close: true}} {
			if _, err := invalid.MarshalBinary(); !errors.Is(err, ErrHTTP) {
				t.Fatalf("encoded %+v", invalid)
			}
		}
	}
	for _, code := range []int{99, 201} {
		if _, _, err := Decode(fmt.Appendf(nil, "HTTP/1.1 %03d Bad\r\n\r\n", code)); !errors.Is(err, ErrHTTP) {
			t.Fatal(code, err)
		}
	}
}

func sendHTTP(t *testing.T, c net.Conn, wire string) {
	t.Helper()
	n, err := io.WriteString(c, wire)
	if n != len(wire) || err != nil {
		t.Fatalf("sent %d/%d: %v", n, len(wire), err)
	}
}

func receiveHTTP(t *testing.T, c net.Conn, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
		t.Fatalf("got %q, want %q: %v", got, want, err)
	}
}

func resultHeader(framing string) string {
	return initial + strings.Replace(resultType, "X-Admin-Script-Status:", framing+"\r\nX-Admin-Script-Status:", 1) + "Expect: 100-continue\r\n\r\n"
}

func TestAgentInterim(t *testing.T) {
	for _, tc := range []struct {
		name, wire string
		err        error
	}{
		{"unsolicited", continueReply + hintsReply + done + "\r\n", nil},
		{"unrequested switch", "HTTP/1.1 101 Switching Protocols\r\n\r\n" + done + "\r\n", ErrSession},
		{"at limit", strings.Repeat(hintsReply+continueReply, 4) + done + "\r\n", nil},
		{"over limit", strings.Repeat(continueReply, 9) + done + "\r\n", ErrLimit},
		{"final followed by interim", done + "\r\n" + continueReply, ErrSession},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer func() { _ = server.Close(); _ = client.Close() }()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			a := Agent{
				Host: "ras.example", URI: "/a", From: "test",
				Execute: func(context.Context, Message) (Result, error) { return Result{}, ErrSession },
			}
			result := make(chan error, 1)
			go func() { result <- a.Run(ctx, client) }()
			receiveHTTP(t, server, initial+"\r\n")
			sendHTTP(t, server, tc.wire)
			if err := <-result; !errors.Is(err, tc.err) || a.pending != nil {
				t.Fatalf("got %v, want %v", err, tc.err)
			}
		})
	}
}

// runContinue uses a virtual clock and the complete two-POST agent flow.
// Check the entity separately, including chunk framing, to catch early,
// duplicate or omitted writes without depending on system scheduling.
func runContinue(t *testing.T, timeout time.Duration, chunked bool, peer func(*testing.T, net.Conn, string)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		server, client := net.Pipe()
		defer func() { _ = server.Close(); _ = client.Close() }()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := server.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
			t.Fatal(err)
		}
		a := Agent{
			Host: "ras.example", URI: "/a", From: "test", Profile: Profile{Chunked: chunked},
			ExpectContinue: true, ContinueTimeout: timeout,
			Execute: func(_ context.Context, m Message) (Result, error) {
				if m.Code != 200 || string(m.Body) != "a" {
					return Result{}, ErrSession
				}
				return Result{Body: []byte("abc")}, nil
			},
		}
		result := make(chan error, 1)
		go func() { err := a.Run(ctx, client); _ = client.Close(); result <- err }()
		receiveHTTP(t, server, initial+"\r\n")
		sendHTTP(t, server, reply+"X-Admin-Next-URI: /a\r\n"+ramType+"Content-Length: 1\r\n\r\na")
		head, body := "Content-Length: 3", "abc"
		if chunked {
			head, body = "Transfer-Encoding: chunked", "3\r\nabc\r\n0\r\n\r\n"
		}
		receiveHTTP(t, server, resultHeader(head))
		peer(t, server, body)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(server); len(b) != 0 || err != nil {
			t.Fatalf("unexpected second write %q: %v", b, err)
		}
	})
}

func TestContinueTimeout(t *testing.T) {
	for _, tc := range []struct {
		name         string
		config, wait time.Duration
		chunked      bool
	}{
		{"default", 0, time.Second, false},
		{"configured", 50 * time.Millisecond, 50 * time.Millisecond, true},
		{"negative", -1, time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runContinue(t, tc.config, tc.chunked, func(t *testing.T, c net.Conn, body string) {
				start := time.Now()
				time.Sleep(tc.wait / 2)
				sendHTTP(t, c, hintsReply+"HTTP/1.1 10")
				receiveHTTP(t, c, body)
				if elapsed := time.Since(start); elapsed != tc.wait {
					t.Fatalf("sent after %s, want %s", elapsed, tc.wait)
				}
				sendHTTP(t, c, "0 Continue\r\n\r\n"+hintsReply+done+"\r\n")
			})
		})
	}
}

func TestContinueInterim(t *testing.T) {
	t.Run("100 after hints", func(t *testing.T) {
		runContinue(t, time.Second, true, func(t *testing.T, c net.Conn, body string) {
			start := time.Now()
			sendHTTP(t, c, hintsReply+continueReply+continueReply)
			receiveHTTP(t, c, body)
			if time.Since(start) != 0 {
				t.Fatal("did not send on 100")
			}
			time.Sleep(2 * time.Second)
			sendHTTP(t, c, hintsReply+done+"\r\n")
		})
	})
	t.Run("early final with slow body", func(t *testing.T) {
		runContinue(t, time.Second, false, func(t *testing.T, c net.Conn, _ string) {
			sendHTTP(t, c, hintsReply+reply+ramType+"Content-Length: 1\r\n\r\n")
			time.Sleep(2 * time.Second)
			sendHTTP(t, c, "a")
		})
	})
	t.Run("early final", func(t *testing.T) {
		runContinue(t, time.Second, false, func(t *testing.T, c net.Conn, _ string) {
			sendHTTP(t, c, hintsReply+done+"\r\n")
		})
	})
}

func TestPSKContinueTimeout(t *testing.T) {
	for _, suite := range []uint16{0x00ae, 0x00a8} {
		t.Run(fmt.Sprintf("%04X", suite), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			raw, client := tcpPair(t)
			if err := raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			key := bytes.Repeat([]byte{0x42}, 16)
			server := tlspsk.Server(raw, &tlspsk.Config{CipherSuites: []uint16{suite}, PSKLength: len(key), LookupPSK: func(_ context.Context, id []byte) (tlspsk.PSKResult, error) {
				if string(id) != "test" {
					return tlspsk.PSKResult{}, nil
				}
				return tlspsk.PSKResult{Keys: [][]byte{key}}, nil
			}})
			defer func() { _ = server.Close() }()
			a := Agent{
				Host: "ras.example", URI: "/a", From: "test",
				ExpectContinue: true, ContinueTimeout: 20 * time.Millisecond,
				Execute: func(context.Context, Message) (Result, error) { return Result{Body: []byte("abc")}, nil },
			}
			result := make(chan error, 1)
			go func() {
				result <- a.RunPSK(ctx, client, &tlspsk.Config{Identity: []byte("test"), PSK: key, CipherSuites: []uint16{suite}})
			}()
			receiveHTTP(t, server, initial+"\r\n")
			sendHTTP(t, server, hintsReply+reply+"X-Admin-Next-URI: /a\r\n"+ramType+"Content-Length: 1\r\n\r\na")
			receiveHTTP(t, server, resultHeader("Content-Length: 3"))
			receiveHTTP(t, server, "abc")
			sendHTTP(t, server, done+"\r\n")
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A failed write must also interrupt a blocked response read on a stream
// that does not support independent read deadlines.
type noReadDeadline struct{ net.Conn }

func (noReadDeadline) SetReadDeadline(time.Time) error { return errors.ErrUnsupported }

func TestContinueFailures(t *testing.T) {
	const wait = 100 * time.Millisecond
	for _, tc := range []struct {
		name    string
		err     error
		elapsed time.Duration
	}{
		{"expectation failed", nil, 0},
		{"cancel during wait", context.Canceled, 0},
		{"shared interim limit", ErrLimit, 0},
		{"write timeout", os.ErrDeadlineExceeded, 2 * wait},
		{"no read deadline", os.ErrDeadlineExceeded, 2 * wait},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				peer, conn := net.Pipe()
				defer func() { _ = peer.Close(); _ = conn.Close() }()
				if tc.name == "no read deadline" {
					conn = noReadDeadline{conn}
				}
				start := time.Now()
				if err := conn.SetWriteDeadline(start.Add(2 * wait)); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				head := resultHeader("Content-Length: 3")
				result := make(chan error, 1)
				go func() {
					x := exchange{Conn: conn}
					result <- withContext(ctx, conn, func() error {
						_, err := x.post([]byte(head+"abc"), true, wait)
						return err
					})
				}()
				receiveHTTP(t, peer, head)
				switch tc.name {
				case "expectation failed":
					sendHTTP(t, peer, "HTTP/1.1 417 Expectation Failed\r\n\r\n")
				case "cancel during wait":
					cancel()
				case "shared interim limit":
					sendHTTP(t, peer, strings.Repeat(hintsReply, 6)+continueReply)
					receiveHTTP(t, peer, "abc")
					sendHTTP(t, peer, hintsReply+hintsReply+done+"\r\n")
				}
				err := <-result
				if tc.err == nil {
					if httpErr, ok := errors.AsType[*HTTPError](err); !ok || httpErr.Code != 417 {
						t.Fatalf("expected 417, got %v", err)
					}
				} else if !errors.Is(err, tc.err) {
					t.Fatalf("got %v, want %v", err, tc.err)
				}
				if elapsed := time.Since(start); elapsed != tc.elapsed {
					t.Fatalf("returned after %s, want %s", elapsed, tc.elapsed)
				}
			})
		})
	}
}

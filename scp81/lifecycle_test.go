package scp81

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// A handler may decline a POST without turning a client error into a
// server failure (Amendment B §3.4.2, RFC 9110 §§15.5.1, 15.5.4).
func TestHandlerRejection(t *testing.T) {
	for _, code := range []int{400, 403, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			server, client := tcpPair(t)
			refused := errors.New("handler failed")
			if code != 500 {
				refused = fmt.Errorf("declined: %w", &HTTPError{Code: code})
			}
			finished := make(chan error, 1)
			go func() {
				finished <- Serve(ctx, server, Principal{Identity: "card"}, func(context.Context, Principal, Message) (Message, error) {
					return Message{}, refused
				})
			}()
			a := Agent{Host: "ras.example", URI: "/a", From: "test", Execute: func(context.Context, Message) (Result, error) {
				t.Error("unexpected script")
				return Result{}, ErrSession
			}}
			err := a.Run(ctx, client)
			if e := <-finished; !errors.Is(e, refused) {
				t.Fatal(e)
			}
			if status, ok := errors.AsType[*HTTPError](err); !ok || status.Code != code || a.pending != nil {
				t.Fatalf("expected terminal %d, got %v, retry %t", code, err, a.pending != nil)
			}
		})
	}
}

// RFC 9112 §7.1 includes the last CRLF after the trailer section.
func TestChunkFramingBudget(t *testing.T) {
	const trailer = "X-Test: "
	for _, extra := range []int{0, 1, 2} {
		var wire strings.Builder
		wire.WriteString(reply + ramType + "Transfer-Encoding: chunked\r\n\r\n")
		wire.WriteString("1\r\nx\r\n0\r\n")
		remaining := maxOverhead - 10 + extra
		for remaining > 0 {
			n := min(4096, remaining)
			wire.WriteString(trailer)
			wire.WriteString(strings.Repeat("a", n-len(trailer)-2))
			wire.WriteString("\r\n")
			remaining -= n
		}
		wire.WriteString("\r\n")
		m, err := (Profile{}).Parse([]byte(wire.String()))
		if extra == 0 && (err != nil || !bytes.Equal(m.Body, []byte("x"))) || extra > 0 && !errors.Is(err, ErrLimit) {
			t.Errorf("overhead %d: %v", maxOverhead+extra, err)
		}
	}
}

func TestIndependentSessions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var server Server
	const peers = 8
	ready := make(chan struct{}, peers)
	release := make(chan struct{})
	finished := make(chan error, 2*peers)
	for i := range peers {
		id := fmt.Sprintf("card-%d", i)
		left, right := net.Pipe()
		t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
		go func() {
			finished <- server.Serve(ctx, left, Principal{Identity: id}, func(_ context.Context, p Principal, r Message) (Message, error) {
				if r.From != id || p.Identity != id {
					return Message{}, ErrSession
				}
				if r.URI == "/start" {
					ready <- struct{}{}
					select {
					case <-release:
					case <-ctx.Done():
						return Message{}, ctx.Err()
					}
					return Message{Code: 200, Kind: RAM, NextURI: "/" + id, Body: []byte(id)}, nil
				}
				if r.URI != "/"+id || string(r.Body) != id || r.ScriptStatus != Delivered {
					return Message{}, ErrSession
				}
				return Message{Code: 204}, nil
			})
		}()
		go func() {
			a := Agent{From: id, Host: "ras.example", URI: "/start", Execute: func(_ context.Context, m Message) (Result, error) { return Result{Body: m.Body}, nil }}
			finished <- a.Run(ctx, right)
		}()
	}
	for range peers {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	close(release)
	for range 2 * peers {
		if err := <-finished; err != nil {
			t.Error(err)
		}
	}
}

func TestResultOwnership(t *testing.T) {
	for _, reject := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		server, client := tcpPair(t)
		saved := []byte{1, 2, 3}
		a := Agent{Host: "ras.example", URI: "/a", From: "test", Execute: func(context.Context, Message) (Result, error) {
			return Result{}, ErrSession
		}}
		a.pending = &Message{Host: a.Host, From: a.From, URI: "/result", Kind: RAM, Body: saved, ScriptStatus: Delivered}
		var received Message
		finished := make(chan error, 1)
		go func() {
			finished <- Serve(ctx, server, Principal{Identity: "card"}, func(_ context.Context, _ Principal, r Message) (Message, error) {
				received = r
				if reject {
					return Message{}, &HTTPError{Code: 403}
				}
				return Message{Code: 204}, nil
			})
		}()
		err := a.Run(ctx, client)
		serverErr := <-finished
		cancel()
		if (err != nil) != reject || (serverErr != nil) != reject || a.pending != nil {
			t.Fatal(err, serverErr, a.pending)
		}
		if !received.Resume || !bytes.Equal(received.Body, []byte{1, 2, 3}) || !bytes.Equal(saved, []byte{0, 0, 0}) {
			t.Fatalf("resume %t, handler %x, retained %x", received.Resume, received.Body, saved)
		}
	}
}

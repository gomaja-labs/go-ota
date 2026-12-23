package scp81

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja-labs/go-ota/script"
	tlspsk "github.com/gomaja-labs/go-tls-psk"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

func tcpPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	a, err := net.DialTimeout("tcp4", l.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return b, a
}

func TestPSKSessions(t *testing.T) {
	for _, suite := range []uint16{0xae, 0xa8} {
		for _, sgp := range []bool{false, true} {
			t.Run(fmt.Sprintf("%04X/sgp02=%t", suite, sgp), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				from, err := ISDRFrom("89001012012341234012345678901224")
				if err != nil {
					t.Fatal(err)
				}
				cfg := Profile{SGP02: sgp, ChunkSize: 109}
				server, client := tcpPair(t)
				k := bytes.Repeat([]byte{0x42}, 16)
				sc := &tlspsk.Config{CipherSuites: []uint16{suite}, PSKLength: 16, LookupPSK: func(_ context.Context, id []byte) (tlspsk.PSKResult, error) {
					if string(id) != "test-agent" {
						return tlspsk.PSKResult{}, nil
					}
					return tlspsk.PSKResult{Keys: [][]byte{k}}, nil
				}}
				cc := &tlspsk.Config{Identity: []byte("test-agent"), PSK: k, CipherSuites: []uint16{suite}}
				if suite == 0xae {
					cc.MaxFragmentLength = 512
				}
				cmd, err := script.New(script.Indefinite).APDU(apdu.Command{INS: 0xd6, Data: bytes.Repeat([]byte{9}, 1400)}).Bytes()
				if err != nil {
					t.Fatal(err)
				}
				result, err := (script.Response{Format: script.Indefinite, APDUs: []apdu.Response{{SW: 0x9000, Data: bytes.Repeat([]byte{8}, 1100)}}}).MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				rounds := 0
				handler := func(_ context.Context, p Principal, r Message) (Message, error) {
					rounds++
					if p.Identity != "test-agent" || p.CipherSuite != suite || p.MaxFragmentLength != cc.MaxFragmentLength || r.From != from || r.Resume != (rounds == 1) || r.Chunked != (sgp && (rounds == 2 || rounds == 4)) {
						return Message{}, fmt.Errorf("round %d peer %+v status %v", rounds, p, r.ScriptStatus)
					}
					switch rounds {
					case 1:
						if r.URI != "/start" || len(r.Body) != 0 {
							return Message{}, ErrHTTP
						}
						return Message{Code: 200, Kind: RAM, Target: aid.GPISD, NextURI: "/result/1", Body: cmd}, nil
					case 2:
						if r.URI != "/result/1" || !r.ExpectContinue || r.Kind != RAM || r.ScriptStatus != Delivered || !bytes.Equal(r.Body, result) {
							return Message{}, ErrHTTP
						}
						return Message{Code: 204, NextURI: "/poll"}, nil
					case 3:
						if r.URI != "/poll" || len(r.Body) != 0 {
							return Message{}, ErrHTTP
						}
						return Message{Code: 200, Kind: RFM, Target: aid.USIM, NextURI: "/result/2", Body: cmd}, nil
					case 4:
						if r.URI != "/result/2" || r.Kind != RFM || !bytes.Equal(r.Body, result) {
							return Message{}, ErrHTTP
						}
						return Message{Code: 204}, nil
					}
					return Message{}, ErrHTTP
				}
				done := make(chan error, 1)
				go func() { done <- (Server{Profile: cfg}).ServePSK(ctx, server, sc, handler) }()
				calls := 0
				a := Agent{Profile: cfg, Host: "ras.example", URI: "/start", From: from, Resume: true, ExpectContinue: true, Execute: func(_ context.Context, m Message) (Result, error) {
					calls++
					if !bytes.Equal(m.Body, cmd) || m.Chunked != sgp || calls == 1 && m.Target != aid.GPISD || calls == 2 && m.Target != aid.USIM {
						return Result{}, ErrSession
					}
					return Result{Body: result}, nil
				}}
				agentErr := a.RunPSK(ctx, client, cc)
				serverErr := <-done
				if agentErr != nil || serverErr != nil || rounds != 4 || calls != 2 {
					t.Fatalf("agent %v, server %v, rounds %d, calls %d", agentErr, serverErr, rounds, calls)
				}
			})
		}
	}
}

func TestTerminalScript(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	s, c := net.Pipe()
	defer func() { _ = s.Close() }()
	defer func() { _ = c.Close() }()
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, s, Principal{Identity: "card"}, func(context.Context, Principal, Message) (Message, error) {
			return Message{Code: 200, Kind: RAM, Body: []byte("final")}, nil
		})
	}()
	called := false
	a := Agent{From: "x", Host: "ras", URI: "/", Execute: func(_ context.Context, m Message) (Result, error) {
		called = string(m.Body) == "final"
		return Result{}, nil
	}}
	err := a.Run(ctx, c)
	if serverErr := <-done; serverErr != nil || err != nil || !called {
		t.Fatal(serverErr, err, called)
	}
}

func TestResumeAfterInterruption(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var calls, retries, acknowledgements atomic.Int32
	a := Agent{From: "card", Host: "ras", URI: "/start", Execute: func(_ context.Context, m Message) (Result, error) {
		calls.Add(1)
		return Result{Body: []byte("previous result")}, nil
	}}
	a.OnResultRetry = func() { retries.Add(1) }
	a.AfterResult = func(context.Context) error {
		acknowledgements.Add(1)
		return nil
	}
	s, c := net.Pipe()
	done := make(chan error, 1)
	go func() {
		defer func() { _ = s.Close() }()
		tmp := make([]byte, 1024)
		if _, err := s.Read(tmp); err != nil {
			done <- err
			return
		}
		b, err := (Message{Code: 200, Kind: RFM, Target: aid.USIM, NextURI: "/next", Body: []byte("once")}).MarshalBinary()
		if err == nil {
			_, err = s.Write(b)
		}
		done <- err
	}()
	first := a.Run(ctx, c)
	_ = c.Close()
	if err := <-done; err != nil || first == nil {
		t.Fatal(err, first)
	}
	if retries.Load() != 1 || acknowledgements.Load() != 0 {
		t.Fatal("lost POST", retries.Load(), acknowledgements.Load())
	}
	s2, c2 := net.Pipe()
	defer func() { _ = s2.Close() }()
	defer func() { _ = c2.Close() }()
	go func() {
		done <- Serve(ctx, s2, Principal{Identity: "card"}, func(_ context.Context, _ Principal, m Message) (Message, error) {
			if !m.Resume || m.URI != "/next" || m.Kind != RFM || string(m.Body) != "previous result" {
				return Message{}, ErrSession
			}
			return Message{Code: 204}, nil
		})
	}()
	if err := a.Run(ctx, c2); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || calls.Load() != 1 {
		t.Fatal(err, calls.Load())
	}
	if retries.Load() != 1 || acknowledgements.Load() != 1 {
		t.Fatal("retried POST", retries.Load(), acknowledgements.Load())
	}
}

func TestCancellationAndRejection(t *testing.T) {
	for _, bad := range []string{"", initial + "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", initial + "Expect: unknown\r\n\r\n"} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		s, c := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- Serve(ctx, s, Principal{Identity: "user"}, func(context.Context, Principal, Message) (Message, error) {
				return Message{}, errors.New("unexpected handler")
			})
		}()
		if bad == "" {
			cancel()
		} else {
			if _, err := io.WriteString(c, bad); err != nil {
				t.Fatal(err)
			}
			var buf [512]byte
			n, err := c.Read(buf[:])
			if err != nil || !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 4") {
				t.Fatal(n, err)
			}
		}
		err := <-done
		cancel()
		_ = c.Close()
		_ = s.Close()
		if err == nil || bad == "" && !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
}

func TestAgentLastRound(t *testing.T) {
	for _, next := range []string{"/result", ""} {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		server, client := net.Pipe()
		calls := 0
		a := Agent{
			Profile: Profile{MaxRounds: 1}, Host: "ras.example", URI: "/a", From: "test",
			Execute: func(context.Context, Message) (Result, error) {
				calls++
				return Result{Body: []byte("result")}, nil
			},
		}
		wire, err := (Message{Code: 200, Kind: RAM, Body: []byte("command"), NextURI: next}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { result <- a.Run(ctx, client) }()
		receiveHTTP(t, server, initial+"\r\n")
		sendHTTP(t, server, string(wire))
		err = <-result
		cancel()
		_ = server.Close()
		_ = client.Close()
		if next != "" && (!errors.Is(err, ErrLimit) || calls != 0) || next == "" && (err != nil || calls != 1) {
			t.Errorf("NextURI %q: %d executions, %v", next, calls, err)
		}
	}
}

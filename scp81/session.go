package scp81

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	tlspsk "github.com/gomaja-labs/go-tls-psk"
)

// Principal is supplied by the authenticated transport. A handler must
// authorize the claimed X-Admin-From and URI against this identity.
type Principal struct {
	Identity          string
	KeyIndex          int
	CipherSuite       uint16
	MaxFragmentLength int
}

// SessionHandler receives one verified POST at a time. Return a 200 with a
// script, or a 204. Set NextURI only to request another POST. Return an
// *HTTPError with code 400 or 403 to reject the request and end the session.
type SessionHandler func(context.Context, Principal, Message) (Message, error)

type Server struct{ Profile Profile }

// Serve runs one administration session over an authenticated connection.
// The caller owns conn, and must close it after the session. Cancellation
// expires its deadlines. The zero profile accepts either body framing.
func Serve(ctx context.Context, conn net.Conn, p Principal, h SessionHandler) error {
	return (Server{}).Serve(ctx, conn, p, h)
}

// Serve enforces the request sequence in Amendment B v1.1.3 §§3.4–3.5.
func (s Server) Serve(ctx context.Context, conn net.Conn, p Principal, h SessionHandler) error {
	if conn == nil || p.Identity == "" || h == nil {
		return ErrSession
	}
	return withContext(ctx, conn, func() error {
		stream := exchange{Conn: conn, Decoder: Decoder{Profile: s.Profile}}
		defer stream.erase()
		var from, host string
		var previous Message
		for i := 0; i < s.Profile.rounds(); i++ {
			valid := func(req Message) bool {
				if req.Code != 0 {
					return false
				}
				if i == 0 {
					return req.Resume || req.ScriptStatus == ""
				}
				if req.Resume || req.From != from || req.Host != host || req.URI != previous.NextURI {
					return false
				}
				if previous.Code == 204 {
					return req.ScriptStatus == ""
				}
				return req.ScriptStatus != "" && (req.ScriptStatus != Delivered || req.Kind == previous.Kind)
			}
			req, err := stream.read(valid, false)
			if err != nil {
				switch {
				case errors.Is(err, ErrExpectation):
					return stream.reject("417 Expectation Failed", err)
				case errors.Is(err, ErrLimit):
					return stream.reject("413 Content Too Large", err)
				case errors.Is(err, ErrHTTP), errors.Is(err, ErrSession):
					return stream.reject("400 Bad Request", err)
				}
				return err
			}
			if !valid(req) || stream.Buffered() != 0 {
				return stream.reject("400 Bad Request", ErrSession)
			}
			from, host = req.From, req.Host
			reply, err := h(ctx, p, req)
			if err != nil {
				// Amendment B §3.4.2, RFC 9110 §§15.5.1, 15.5.4. Keep
				// the handler's diagnostic local and send only the status.
				if e, ok := errors.AsType[*HTTPError](err); ok && e != nil {
					switch e.Code {
					case 400:
						return stream.reject("400 Bad Request", err)
					case 403:
						return stream.reject("403 Forbidden", err)
					}
				}
				return stream.reject("500 Internal Server Error", err)
			}
			// RFC 9112 §9.6. Never solicit a further POST on a closing
			// connection, even if a handler supplied a continuation URI.
			reply.Close = reply.Close || req.Close
			if reply.Code != 200 && reply.Code != 204 || reply.Close && reply.NextURI != "" {
				return stream.reject("500 Internal Server Error", ErrSession)
			}
			if reply.NextURI != "" && i+1 == s.Profile.rounds() {
				return stream.reject("500 Internal Server Error", ErrLimit)
			}
			wire, err := s.Profile.Marshal(reply)
			if err != nil {
				return stream.reject("500 Internal Server Error", err)
			}
			err = stream.write(wire)
			clear(wire)
			if err != nil {
				return err
			}
			if reply.NextURI == "" {
				return nil
			}
			previous = Message{Code: reply.Code, Kind: reply.Kind, NextURI: reply.NextURI}
		}
		return ErrLimit
	})
}

// ServePSK owns raw, establishes a fresh TLS 1.2 PSK channel and closes
// it when the session ends (SGP.02 v4.3 §2.4.4.1).
func (s Server) ServePSK(ctx context.Context, raw net.Conn, cfg *tlspsk.Config, h SessionHandler) error {
	if raw == nil {
		return ErrSession
	}
	if cfg == nil || cfg.AllowNULL || h == nil {
		_ = raw.Close()
		return ErrSession
	}
	c := tlspsk.Server(raw, cfg)
	defer func() { _ = c.Close() }()
	if err := c.HandshakeContext(ctx); err != nil {
		return err
	}
	state := c.ConnectionState()
	return s.Serve(ctx, c, Principal{Identity: string(state.Identity), KeyIndex: state.KeyIndex, CipherSuite: state.CipherSuite, MaxFragmentLength: state.MaxFragmentLength}, h)
}

// withContext interrupts blocked stream I/O without extending a deadline
// already imposed by the transport owner.
func withContext(ctx context.Context, c net.Conn, run func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(finished)
		if err := c.SetDeadline(time.Now()); err != nil {
			_ = c.Close()
		}
	})
	defer func() {
		if !stop() {
			<-finished
		}
	}()
	err := run()
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

type exchange struct {
	net.Conn
	Decoder
	buf [8192]byte
}

// Only scratch storage belongs to the stream. Complete bodies have
// already passed to the handler or executor.
func (x *exchange) erase() {
	clear(x.buf[:])
	clear(x.Decoder.buf)
	clear(x.state.m.Body)
}

func (x *exchange) reject(status string, reason error) error {
	return errors.Join(reason, x.write([]byte("HTTP/1.1 "+status+"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")))
}

func (x *exchange) write(b []byte) error {
	for len(b) > 0 {
		n, err := x.Write(b)
		if err != nil {
			return fmt.Errorf("scp81: write: %w", err)
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// When waiting for 100 Continue, yield at a final response's header
// boundary even if the body is incomplete. Feed retains the parser state
// so the caller can stop the continue timer and resume the same message.
func (x *exchange) read(accept func(Message) bool, stopAtFinalHeaders bool) (Message, error) {
	var input []byte
	var readErr error
	for {
		m, err := x.Feed(input)
		switch {
		case errors.Is(err, ErrContinue):
			if accept == nil || !accept(m) {
				return Message{}, ErrSession
			}
			if err := x.write([]byte("HTTP/1.1 100 Continue\r\n\r\n")); err != nil {
				return Message{}, err
			}
		case !errors.Is(err, ErrNeedMore):
			return m, err
		case stopAtFinalHeaders && x.state.m.Code >= 200:
			return Message{}, ErrNeedMore
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) && x.Buffered() > 0 {
				readErr = io.ErrUnexpectedEOF
			}
			return Message{}, fmt.Errorf("scp81: read: %w", readErr)
		}
		n, e := x.Read(x.buf[:])
		if n == 0 && e == nil {
			return Message{}, io.ErrNoProgress
		}
		input, readErr = x.buf[:n], e
	}
}

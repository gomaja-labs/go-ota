package scp81

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"time"

	tlspsk "github.com/gomaja-labs/go-tls-psk"
)

// Result carries the delivery status of a script. A zero status with
// a response body means Delivered. Card SWs belong in Body.
type Result struct {
	Status ScriptStatus
	Body   []byte
}

// Agent is the card end of one administration session. Keep its configuration
// and authenticated peer fixed across retries. The issuer controls scheduling
// and retry limits. Discard the Agent when abandoning an interrupted session.
// An Agent must not be copied after first use.
type Agent struct {
	Profile                Profile
	Host, URI, From        string
	Resume, ExpectContinue bool
	// ContinueTimeout bounds the wait for 100 Continue after sending
	// headers. Non-positive values select one second (RFC 9110 §10.1.1).
	ContinueTimeout time.Duration
	Execute         func(context.Context, Message) (Result, error)
	// AfterResult runs after a successful result POST, including a retry,
	// before processing the reply's next command or closing the session.
	AfterResult func(context.Context) error
	// OnResultRetry runs before session release when the result POST
	// is retained for another connection.
	OnResultRetry func()
	// PSKIdentity, when set by a trigger, pins the client identity for
	// RunPSK (Amendment B v1.1.3 §§3.3.2 and 3.7.3).
	PSKIdentity string
	// BeginSession optionally reserves card resources for one connection.
	// Return a context canceled on card reset and a release function
	// called on every exit, including transport failure.
	BeginSession func(context.Context) (context.Context, func(), error)

	mu      sync.Mutex
	pending *Message
}

func (a *Agent) acquire(ctx context.Context) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if !a.mu.TryLock() {
		return nil, nil, ErrSession
	}
	var release func()
	if a.BeginSession != nil {
		var err error
		ctx, release, err = a.BeginSession(ctx)
		if err != nil {
			a.mu.Unlock()
			return nil, nil, err
		}
	}
	return ctx, func() {
		defer a.mu.Unlock()
		if release != nil {
			defer release()
		}
		if a.pending != nil && a.pending.ScriptStatus != "" && a.OnResultRetry != nil {
			a.OnResultRetry()
		}
	}, nil
}

// Run uses a caller-owned authenticated stream. On a transport break Run
// can be called again with a fresh stream to repeat the outstanding POST
// with X-Admin-Resume, without repeating local execution (§3.5).
func (a *Agent) Run(ctx context.Context, c net.Conn) error {
	if c == nil {
		return ErrSession
	}
	ctx, release, err := a.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	return a.run(ctx, c)
}

// RunPSK owns raw and negotiates a fresh TLS channel, including on an
// HTTP-level retry. A TLS alert invalidates pending administration state.
func (a *Agent) RunPSK(ctx context.Context, raw net.Conn, cfg *tlspsk.Config) error {
	if raw == nil {
		return ErrSession
	}
	if cfg == nil || cfg.AllowNULL || a.PSKIdentity != "" && a.PSKIdentity != string(cfg.Identity) {
		_ = raw.Close()
		return ErrSession
	}
	ctx, release, err := a.acquire(ctx)
	if err != nil {
		_ = raw.Close()
		return err
	}
	defer release()
	c := tlspsk.Client(raw, cfg)
	defer func() { _ = c.Close() }()
	err = c.HandshakeContext(ctx)
	if err == nil {
		err = a.run(ctx, c)
	}
	if _, ok := errors.AsType[tlspsk.AlertError](err); ok {
		if a.pending != nil {
			clear(a.pending.Body)
		}
		a.pending = nil
	}
	return err
}

func (a *Agent) run(ctx context.Context, c net.Conn) error {
	if a.Execute == nil {
		return ErrSession
	}
	return withContext(ctx, c, func() error {
		stream := exchange{Conn: c, Decoder: Decoder{Profile: a.Profile}}
		defer stream.erase()
		req := Message{From: a.From, Host: a.Host, URI: a.URI, Resume: a.Resume}
		if a.pending != nil {
			req = *a.pending
			req.Resume = true
			if req.Host != a.Host || req.From != a.From {
				return ErrSession
			}
		}
		rounds := a.Profile.rounds()
		for i := range rounds {
			a.pending = nil
			wire, err := a.Profile.Marshal(req)
			if err != nil {
				clear(req.Body)
				return err
			}
			reply, err := stream.post(wire, req.ExpectContinue, a.ContinueTimeout)
			clear(wire)
			if err != nil {
				var status *HTTPError
				if !errors.As(err, &status) && !errors.Is(err, ErrHTTP) && !errors.Is(err, ErrSession) && !errors.Is(err, ErrLimit) && !errors.Is(err, ErrExpectation) {
					a.pending = &req
				} else {
					clear(req.Body)
				}
				return err
			}
			clear(req.Body)
			// Amendment B v1.2 §§3.4–3.5. Only a final successful reply
			// acknowledges a result, even if it also carries a new script.
			if req.ScriptStatus != "" && a.AfterResult != nil {
				if err := a.AfterResult(ctx); err != nil {
					return err
				}
			}
			// Amendment B v1.2 §§3.4–3.5. Reserve the next POST before
			// executing a command whose result the server requested.
			if reply.NextURI != "" && i+1 == rounds {
				return ErrLimit
			}
			req = Message{From: a.From, Host: a.Host, URI: reply.NextURI}
			if reply.Code == 200 {
				result, err := a.Execute(ctx, reply)
				if err != nil {
					return err
				}
				if reply.NextURI == "" {
					return nil
				}
				req.ScriptStatus = result.Status
				if len(result.Body) > 0 {
					req.Kind, req.Body = reply.Kind, bytes.Clone(result.Body)
					req.ExpectContinue = a.ExpectContinue
					if req.ScriptStatus == "" {
						req.ScriptStatus = Delivered
					}
				}
				if req.ScriptStatus == "" {
					return ErrSession
				}
			}
			if reply.NextURI == "" {
				return nil
			}
		}
		return ErrLimit
	})
}

// RFC 9110 §15.2. The limit covers both sides of a solicited 100
// Continue and is independent of the number of administration rounds.
const maxInterim = 8

func (x *exchange) post(wire []byte, expect bool, timeout time.Duration) (Message, error) {
	var body []byte
	if expect {
		split := bytes.Index(wire, []byte("\r\n\r\n")) + 4
		wire, body = wire[:split], wire[split:]
	}
	if err := x.write(wire); err != nil {
		return Message{}, err
	}
	remaining := maxInterim
	if expect {
		m, err := x.waitContinue(body, timeout, &remaining)
		if err != nil || m.Code != 100 {
			return m, err
		}
	}
	return x.readReply(false, &remaining)
}

// waitContinue sends the complete framed entity exactly once, on 100 or
// timeout (RFC 9110 §10.1.1). The timer leaves an in-progress TLS read and
// the caller's deadlines intact. Stop decides which path owns the write.
func (x *exchange) waitContinue(body []byte, timeout time.Duration, remaining *int) (Message, error) {
	if timeout <= 0 {
		timeout = time.Second
	}
	sent := make(chan error, 1)
	timer := time.AfterFunc(timeout, func() {
		err := x.write(body)
		if err != nil {
			// Interrupt readReply if the peer is still waiting for the body.
			if e := x.SetReadDeadline(time.Now()); e != nil {
				_ = x.Close()
			}
		}
		sent <- err
	})
	m, err := x.readReply(true, remaining)
	if !timer.Stop() {
		if sendErr := <-sent; sendErr != nil {
			return Message{}, sendErr
		}
	} else if err == nil && m.Code == 100 {
		err = x.write(body)
	}
	if errors.Is(err, ErrNeedMore) {
		// A final response has started. Finish it without sending the
		// pending request body, even if the response arrives slowly.
		return x.readReply(false, remaining)
	}
	return m, err
}

func (x *exchange) readReply(awaitContinue bool, remaining *int) (Message, error) {
	for {
		m, err := x.read(nil, awaitContinue)
		if err != nil {
			return Message{}, err
		}
		if !informational(m.Code) {
			if m.Code != 200 && m.Code != 204 || x.Buffered() != 0 {
				return Message{}, ErrSession
			}
			return m, nil
		}
		// RFC 9110 §§7.8, 15.2.2. We never request an upgrade, so
		// a 101 cannot be followed by another HTTP response here.
		if m.Code == 101 {
			return Message{}, ErrSession
		}
		if *remaining == 0 {
			return Message{}, ErrLimit
		}
		*remaining--
		if awaitContinue && m.Code == 100 {
			return m, nil
		}
	}
}

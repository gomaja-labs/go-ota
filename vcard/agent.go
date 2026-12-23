package vcard

import (
	"context"
	"time"

	"github.com/gomaja-labs/go-ota/push"
	"github.com/gomaja-labs/go-ota/scp81"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/aid"
)

// AgentOptions are issuer defaults. Authenticated trigger values override
// the corresponding HTTP defaults (Amendment B v1.1.3 §3.7). Transport
// selection and PSK lookup remain with the issuer.
type AgentOptions struct {
	Profile                scp81.Profile
	Host, URI, From        string
	Resume, ExpectContinue bool
	ContinueTimeout        time.Duration
	Trigger                push.Trigger
}

// A command session ends when the transport closes or the target or
// media type changes (Amendment B v1.1.3 §3.6). An omitted RAM target
// and an explicit target count as different sessions even for the same SD.
type administration struct {
	cancel    context.CancelFunc
	route     *route
	target    aid.AID
	after     scriptTail
	retry     bool
	delivered bool
}

func (c *Card) endCommand(s *administration) {
	if r := s.route; r != nil {
		r.reserved = false
		s.after = scriptTail{}
		s.delivered = false
		if r.chain != nil && r.chain.kvn == 0 {
			c.end(r)
		}
		r.cursor = cursor{}
		s.route = nil
	}
}

// ETSI TS 102 226 V19.0.0 §5.2.1.2. Keep the route reserved if
// cancellation interrupts the suffix after the server accepted the POST.
func (c *Card) finishResult(ctx context.Context, s *administration) error {
	r := s.after.route
	if r == nil {
		return nil
	}
	err := c.resume(ctx, &s.after)
	s.delivered = s.after.route != nil
	r.reserved = s.delivered
	return err
}

// Agent binds SCP81 execution to one provisioned Security Domain. Use
// Agent.RunPSK for TLS 1.2, or Run over an externally authenticated link.
// The caller must bind the transport identity to id. Cross-domain
// forwarding is denied. An RFM application selects its ADF or the MF. Create
// a fresh agent after Reset. Only one session may use a domain at a time.
func (c *Card) Agent(id aid.AID, opts AgentOptions) (*scp81.Agent, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.domains[id]
	if d == nil {
		return nil, ErrConfig
	}
	if _, err := opts.Trigger.Encode(d.profile); err != nil {
		return nil, err
	}
	a := &scp81.Agent{
		Profile: opts.Profile, Host: opts.Host, From: opts.From, URI: opts.URI,
		Resume: opts.Resume, ExpectContinue: opts.ExpectContinue, ContinueTimeout: opts.ContinueTimeout,
	}
	// Route before reporting an unknown template to avoid exposing
	// application details for a target outside this Security Domain.
	a.Profile.ReportUnknownTemplate = true
	if sec := opts.Trigger.Security; sec != nil {
		if dek := d.tlsDEK; dek != nil && (sec.KeyVersion != byte(dek.Version) || sec.KeyID != dek.PSKID) {
			return nil, ErrConfig
		}
		a.PSKIdentity = sec.Identity
	}
	if opts.Trigger.Host != "" {
		a.Host = opts.Trigger.Host
	}
	if opts.Trigger.AgentID != "" {
		a.From = opts.Trigger.AgentID
	}
	if opts.Trigger.URI != "" {
		a.URI = opts.Trigger.URI
	}
	if _, err := a.Profile.Marshal(scp81.Message{Host: a.Host, URI: a.URI, From: a.From, Resume: a.Resume}); err != nil {
		return nil, err
	}
	epoch := c.epoch
	s := new(administration)
	a.BeginSession = func(ctx context.Context) (context.Context, func(), error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if d.active != nil || c.epoch != epoch {
			return nil, nil, scp81.ErrSession
		}
		if s.delivered {
			// Finish interrupted local work without repeating its POST.
			err := c.finishResult(ctx, s)
			if !s.delivered {
				c.endCommand(s)
			}
			if err != nil {
				return nil, nil, err
			}
		}
		s.retry = false
		scoped, cancel := context.WithCancel(ctx)
		s.cancel = cancel
		d.active = s
		return scoped, func() {
			defer cancel()
			c.mu.Lock()
			defer c.mu.Unlock()
			if d.active == s {
				if !s.retry && !s.delivered {
					c.endCommand(s)
				}
				d.active = nil
			}
		}, nil
	}
	a.OnResultRetry = func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		s.retry = s.after.route != nil
	}
	a.AfterResult = func(ctx context.Context) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if d.active != s {
			return scp81.ErrSession
		}
		return c.finishResult(ctx, s)
	}
	a.Execute = func(ctx context.Context, m scp81.Message) (scp81.Result, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return scp81.Result{}, err
		}
		if d.active != s || s.after.route != nil {
			return scp81.Result{}, scp81.ErrSession
		}
		if err := c.resume(ctx, &c.afterSMS); err != nil {
			return scp81.Result{}, err
		}
		if s.route != nil && (s.target != m.Target || s.route.kind != m.Kind) {
			c.endCommand(s)
		}
		if m.Code != 200 {
			return scp81.Result{}, scp81.ErrSession
		}
		if m.Target != "" && m.Target != id {
			if c.domains[m.Target] != nil {
				return scp81.Result{Status: scp81.SecurityError}, nil
			}
			if _, known := d.entries[m.Target]; known && m.Kind == scp81.RAM {
				return scp81.Result{Status: scp81.NotSecurityDomain}, nil
			}
		}
		var selected *route
		for tar, r := range d.routes {
			if r.kind != m.Kind || m.Target != "" && m.Target != r.app {
				continue
			}
			if selected != nil && r.app != selected.app {
				return scp81.Result{Status: scp81.UnknownApplication}, nil
			}
			if selected == nil || tar < selected.tar {
				selected = r
			}
		}
		if selected == nil {
			return scp81.Result{Status: scp81.UnknownApplication}, nil
		}
		if selected.reserved {
			return scp81.Result{}, scp81.ErrSession
		}
		s.route, s.target = selected, m.Target
		// Authentication and routing succeeded. An unknown template tag
		// belongs in the application response (TS 102 226 V19.0.0 §5.2.2,
		// table 5.12), including a compact script on this expanded bearer.
		if len(m.Body) == 0 || m.Body[0] != 0xaa && m.Body[0] != 0xae {
			c.endCommand(s)
			format := script.Definite
			if opts.Profile.SGP02 {
				format = script.Indefinite
			}
			b, err := failure(format, 1, script.BadFormat, 1)
			return scp81.Result{Status: scp81.Delivered, Body: b}, err
		}
		b, err := c.execute(ctx, selected, 0, m.Body, &s.after)
		if err != nil {
			return scp81.Result{}, err
		}
		if s.after.route != nil {
			selected.reserved = true
			// Amendment B v1.2 §3.4. A terminal script has no result POST.
			if m.NextURI == "" {
				if err := c.finishResult(ctx, s); err != nil {
					return scp81.Result{}, err
				}
			}
		}
		return scp81.Result{Status: scp81.Delivered, Body: b}, nil
	}
	return a, nil
}

package vcard

import (
	"context"
	"errors"

	"github.com/gomaja-labs/go-ota/internal/tlv"
	"github.com/gomaja-labs/go-ota/scp81"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
)

// A chain belongs to exactly one receiving application. Remote selections
// live on a dedicated logical channel. Only safe selection operations are
// replayed to restore a persistent context after Reset.
type chain struct {
	persistent bool
	compact    bool
	kvn        byte
	channel    int
	selections []apdu.Command
	loading    *loadState
	store      []byte
	storeBlock int
	pending    apdu.Response
}

func (c *Card) end(r *route) {
	old := r.chain
	r.chain = nil
	if old != nil && old.channel != 0 {
		a, err := apdu.CloseChannel(old.channel)
		if err == nil {
			_, _ = c.files.Transmit(context.Background(), a)
		}
	}
}

func failure(f script.Format, n int, tag, code byte) ([]byte, error) {
	if f == script.Indefinite {
		n = 0
	}
	return (script.Response{Format: f, Executed: n, Failure: &script.Failure{Tag: tag, Code: code}}).MarshalBinary()
}

// A suspended script owns its original selection and action policy.
// ParsePrefix copied all values, so the decrypted packet can be cleared.
type scriptTail struct {
	route   *route
	chain   *chain
	step    byte
	rest    script.Script
	bad     *script.FormatError
	busy    bool
	onError script.Command
}

func (c *Card) resume(ctx context.Context, pending *scriptTail) error {
	if c.continuation {
		return errors.New("vcard: receipt still awaiting GET RESPONSE")
	}
	if c.submits > 0 {
		return errors.New("vcard: receipt still awaiting FETCH")
	}
	if pending.route == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r := pending.route
	if r.chain != pending.chain {
		return scp81.ErrSession
	}
	_, ok, err := c.run(ctx, r, pending.rest, pending.bad, pending)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err != nil || !ok || !continues(r, pending.step) {
		c.end(r)
	}
	*pending = scriptTail{}
	return err
}

func continues(r *route, step byte) bool {
	return step == script.First || step == script.FirstPersistent || step == script.More ||
		r.chain.compact && r.chain.loading != nil
}

// TS 102 226 V19.0.0 §§4, 5.2.1.4 and 5.2.2. A malformed object
// terminates execution at that point. Reset can invalidate a predecessor.
func (c *Card) execute(ctx context.Context, r *route, kvn byte, b []byte, tail *scriptTail) ([]byte, error) {
	s, err := script.ParsePrefix(b)
	bad, _ := errors.AsType[*script.FormatError](err)
	if err != nil && len(s.Commands) == 0 {
		c.end(r)
		f := script.Definite
		if len(b) > 0 && b[0] == 0xae {
			f = script.Indefinite
		}
		if bad != nil {
			return failure(f, bad.Index, script.BadFormat, bad.Code)
		}
		if len(b) > 0 && b[0]&3 == 0 {
			return (script.Response{Format: script.Compact, Executed: 1, APDUs: []apdu.Response{status(apdu.SWBadData)}}).MarshalBinary()
		}
		// TS 102 226 §§5.2.2 (table 5.12), 5.3. Apply the same
		// format diagnostics to the outer template and its objects.
		if len(b) > 0 && b[0] != 0xaa && b[0] != 0xae {
			return failure(f, 1, script.BadFormat, 1)
		}
		if len(b) == 1 {
			return failure(f, 1, script.BadFormat, 3)
		}
		return failure(f, 1, script.BadFormat, 2)
	}
	var step byte
	if a := s.Commands[0]; a.Tag == script.Chaining {
		step = a.Value[0]
	}
	switch step {
	case script.More, script.Last:
		if r.chain == nil || r.chain.compact || r.chain.kvn != kvn {
			return failure(s.Format, 1, script.Chaining, 1)
		}
	default:
		// In compact RAM the LOAD context alone spans scripts. Never
		// carry a T=0 GET RESPONSE or a different KVN's transaction
		// into a new message (TS 102 226 V19.0.0 §§8.2.1.0, 8.2.1.4).
		if s.Format == script.Compact && r.chain != nil && r.chain.compact && r.chain.kvn == kvn {
			r.chain.pending = apdu.Response{}
			break
		}
		c.end(r)
		if step == script.FirstPersistent && r.kind != scp81.RFM {
			return failure(s.Format, 1, script.Chaining, 2)
		}
		r.chain = &chain{persistent: step == script.FirstPersistent, compact: s.Format == script.Compact, kvn: kvn}
	}
	keep := false
	defer func() {
		if !keep {
			c.end(r)
		}
	}()
	for _, a := range s.Commands[:min(2, len(s.Commands))] {
		if a.IsAction(script.ProactiveSessionIndication) && c.busy {
			return failure(s.Format, 1, script.ImmediateAction, 1)
		}
	}
	if r.kind == scp81.RFM && r.chain.channel == 0 {
		sw, err := c.selectRoute(ctx, r)
		if err != nil {
			return nil, err
		}
		if !sw.Success() {
			if step != 0 {
				return failure(s.Format, 1, script.Chaining, 3)
			}
			if s.Format == script.Indefinite {
				return (script.Response{Format: s.Format, APDUs: []apdu.Response{status(sw)}}).MarshalBinary()
			}
			return (script.Response{Format: s.Format, Executed: 1, APDUs: []apdu.Response{status(sw)}}).MarshalBinary()
		}
	}
	reply, ok, err := c.run(ctx, r, s, bad, tail)
	if tail.route != nil {
		tail.step = step
		keep = true
	} else {
		keep = err == nil && ok && continues(r, step)
	}
	return reply, err
}

func (c *Card) run(ctx context.Context, r *route, s script.Script, bad *script.FormatError, tail *scriptTail) ([]byte, bool, error) {
	var responses []apdu.Response
	var onError script.Command
	var count int
	ok := true
	// Reserve framing, security header and final block padding. The maximum
	// SMS submission is 255 segments with a 16-bit concatenation reference.
	const responseOverhead = 7 // R-APDU tag, up to four length octets and SW1/SW2.
	limit := tlv.Max - 32
	if r.chain.kvn != 0 {
		limit = 255*133 - 2 - 64
	}
	busy := c.busy
	resuming := tail.route != nil
	if resuming {
		busy, onError = tail.busy, tail.onError
	}
	result := func() ([]byte, error) {
		out, err := script.Results(s, count, responses)
		if err != nil {
			return nil, err
		}
		return out.MarshalBinary()
	}
	for i, a := range s.Commands {
		if resuming {
			// A cancelled command can be retried with the same selection,
			// partial STORE DATA and error action, without replaying writes.
			tail.rest.Commands = s.Commands[i:]
			tail.onError = onError
		}
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		count = i + 1
		switch a.Tag {
		case script.ImmediateAction:
			switch {
			case a.IsAction(script.EarlyResponse):
				// TS 102 226 V19.0.0 §5.2.1.2. Return through the
				// bearer before executing any following command TLV.
				data, err := result()
				if err == nil && count < len(s.Commands) {
					*tail = scriptTail{
						route: r, chain: r.chain, busy: busy, onError: onError, bad: bad,
						rest: script.Script{Format: s.Format, Commands: s.Commands[count:]},
					}
				}
				return data, bad == nil, err
			case !busy && !a.IsAction(script.ProactiveSessionIndication):
				if err := r.sd.action(a, c.queue); err != nil {
					return nil, false, err
				}
			}
		case script.ErrorAction:
			onError = a
		case script.CAPDU:
			var reply apdu.Response
			var err error
			budget := limit - responseOverhead
			if r.kind == scp81.RFM {
				reply, err = c.file(ctx, r, a.APDU, s.Format)
			} else {
				reply = c.management(r, a.APDU, s.Format, budget)
			}
			if err != nil {
				return nil, false, err
			}
			if !resuming {
				// TS 102 226 V19.0.0 §§5.1.1, 5.2.1.1. Stop before a further
				// R-APDU would overflow the response. A partial reply carries 62F1.
				if len(reply.Data) > budget {
					reply.Data = reply.Data[:budget]
					reply.SW = 0x62f1
				}
				responses = append(responses, reply)
				if s.Format == script.Indefinite || a.APDU.Le != 0 {
					limit -= len(reply.Data) + responseOverhead
				}
			}
			sw := reply.SW
			if sw == 0x62f1 || !sw.Success() && sw.Category() != apdu.Warning && sw.Category() != apdu.ResponseAvailable && sw.Category() != apdu.CorrectLength {
				ok = false
				if !busy && len(onError.Value) > 0 {
					if err := r.sd.action(onError, c.queue); err != nil {
						return nil, false, err
					}
				}
			}
		}
		if !ok || limit < responseOverhead {
			break
		}
	}
	if resuming {
		// No second response, even for a malformed suffix.
		return nil, ok && bad == nil, nil
	}
	if bad != nil && ok && count == len(s.Commands) && limit >= responseOverhead {
		// In table 5.10 the bad-format object occupies the final slot.
		// Only case 2 and 4 responses precede it in a definite reply.
		out := script.Response{Format: s.Format, Failure: &script.Failure{Tag: script.BadFormat, Code: bad.Code}}
		if s.Format == script.Definite {
			out.Executed = bad.Index
			n := 0
			for _, a := range s.Commands {
				if a.Tag == script.CAPDU {
					if a.APDU.Le != 0 {
						out.APDUs = append(out.APDUs, responses[n])
					}
					n++
				}
			}
		} else {
			out.APDUs = responses
		}
		data, err := out.MarshalBinary()
		return data, false, err
	}
	data, err := result()
	return data, ok, err
}

func (d *domain) action(a script.Command, enqueue func(cat.Proactive) error) error {
	var p cat.Proactive
	if len(a.Value) == 1 {
		var ok bool
		p, ok = d.actions[a.Value[0]]
		if !ok || script.ValidateAction(a.Tag, p) != nil {
			return nil
		}
	} else {
		var err error
		p, err = a.Proactive()
		if err != nil {
			return err
		}
	}
	return enqueue(p)
}

package vcard

import (
	"context"

	"github.com/gomaja-labs/go-ota/push"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/scp81"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/smspp"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
)

// Delivery carries the packet to include in a DELIVER-REPORT (without
// UDH), and any additional MO messages. A nil Report means no report data.
type Delivery struct {
	Report []byte
	Submit []smspp.TPDU
}

// Request is an authenticated administration trigger. The embedding
// application supplies connection policy, credentials and a transport.
type Request struct {
	Domain  aid.AID
	Trigger push.Trigger
}

// Requests drains accepted triggers in arrival order.
func (c *Card) Requests() []Request {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.triggers
	c.triggers = nil
	return out
}

// Envelope is the sim.SecurityDomain callback. It reassembles SMS-PP,
// returns at most 128 bytes of acknowledgement and queues any MO TPDUs
// as SEND SHORT MESSAGE commands (TS 31.111 V19.4.0 §§6.6.9, 7.1.1).
func (c *Card) Envelope(ctx context.Context, e cat.Envelope) (apdu.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return terminalDomain{c}.Envelope(ctx, e)
}

// Transmit holds mu throughout the private terminal callback and the
// subsequent update of the GET RESPONSE state.
type terminalDomain struct{ *Card }

func (c terminalDomain) Envelope(ctx context.Context, e cat.Envelope) (apdu.Response, error) {
	sc, raw, ok := e.SMS()
	if !ok {
		return status(apdu.SWBadData), nil
	}
	part, err := smspp.ParseDeliver(raw)
	if err != nil {
		return status(apdu.SWBadData), nil
	}
	if err := ctx.Err(); err != nil {
		return apdu.Response{}, err
	}
	if c.continuation || c.submits > 0 {
		return status(apdu.SWBusy), nil
	}
	b, complete, err := c.collector.Add(part)
	if err != nil {
		c.collector.Reset()
		return status(apdu.SWBadData), nil
	}
	if !complete {
		return success(nil), nil
	}
	// TS 102 226 V19.0.0 §5.2.1.2. Hand the report and every MO
	// segment to the terminal before resuming the script.
	d, err := c.download(ctx, b, part.OA.Number())
	if err != nil {
		return apdu.Response{}, err
	}
	if err := c.queueSubmits(sc, d.Submit); err != nil {
		c.discardSMS()
		return apdu.Response{}, err
	}
	if len(d.Report) == 0 {
		return success(nil), nil
	}
	report := success(append([]byte{2, smspp.ResponseIE, 0}, d.Report...))
	if !c.busy {
		report.SW = c.afterSMS.indication()
	}
	return report, nil
}

func (c *Card) queueSubmits(sc []byte, parts []smspp.TPDU) error {
	for i, m := range parts {
		wire, err := m.MarshalBinary()
		if err != nil {
			return err
		}
		// ETSI TS 102 223 V19.0.0 §6.5.1. FETCH is serialized with
		// TERMINAL RESPONSE, so number 01 is free again at part 255.
		p, err := cat.SendSM(byte(i%254+1), 0, sc, wire)
		if err != nil {
			return err
		}
		if err := c.queue(p); err != nil {
			return err
		}
		c.submits++
	}
	return nil
}

func (c *Card) discardSMS() {
	if r := c.afterSMS.route; r != nil {
		c.end(r)
		c.afterSMS = scriptTail{}
	}
}

// Advertise the size of a following proactive command (TS 102 221
// V18.4.0 §7.4.2.1) without queuing it until FETCH. Never look past
// an APDU, whose status may stop execution or trigger an error action.
func (tail *scriptTail) indication() apdu.StatusWord {
	for _, a := range tail.rest.Commands {
		if a.Tag == script.CAPDU {
			break
		}
		if a.Tag == script.ImmediateAction {
			var size int
			err := tail.route.sd.action(a, func(p cat.Proactive) error {
				b, err := p.MarshalBinary()
				size = len(b)
				return err
			})
			if err == nil && size > 0 {
				return 0x9100 | apdu.StatusWord(byte(size))
			}
		}
	}
	return apdu.SWSuccess
}

// Download processes a reassembled SMS-PP command packet starting at CPL.
// It returns MO TPDUs directly, without queuing a duplicate SEND SHORT
// MESSAGE. Use Transmit for the full ENVELOPE and CAT flow.
// After an Early Response, deliver the receipt and call Resume to run
// the remaining commands. The next command also resumes them automatically.
func (c *Card) Download(ctx context.Context, packet []byte, originator string) (Delivery, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.download(ctx, packet, originator)
}

// Resume runs any remaining SMS commands after an Early Response, once.
// It never emits a second receipt. Reset discards a suspended script.
func (c *Card) Resume(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.resume(ctx, &c.afterSMS)
}

func (c *Card) download(ctx context.Context, b []byte, originator string) (Delivery, error) {
	if err := ctx.Err(); err != nil {
		return Delivery{}, err
	}
	if err := c.resume(ctx, &c.afterSMS); err != nil {
		return Delivery{}, err
	}
	f, err := scp80.Inspect(b, false, scp80.SMSPP)
	if err != nil || f.SPI.Integrity() != scp80.CC || f.SPI.Counter() < scp80.Higher {
		return Delivery{}, nil
	}
	r := c.routes[f.TAR]
	if r == nil {
		return Delivery{}, nil
	}
	v, err := (scp80.Header{SPI: f.SPI, KIc: f.KIc, KID: f.KID}).KVN()
	if err != nil || v == 0 || r.sd.keys[v] == nil {
		return Delivery{}, nil
	}
	slot := r.sd.keys[v]
	// Take a snapshot before executing PUT KEY. A replacement must still
	// return its receipt under the old keys (TS 102 226 V19.0.0 §8.2.1.5.0).
	transport, err := slot.crypter()
	if err != nil {
		return Delivery{}, err
	}
	cmd, err := scp80.OpenCommand(b, transport, scp80.SMSPP, slot.macLength)
	if err != nil || !cmd.Authenticated {
		// TS 31.111 V19.4.0 §7.1.1.1 prohibits PoR on failed authentication.
		return Delivery{}, nil
	}
	defer clear(cmd.Data)
	if r.reserved {
		return Delivery{}, scp81.ErrSession
	}
	h := cmd.Header
	code := scp80.OK
	var data []byte
	switch {
	case r.sd.confidential && !h.SPI.Ciphered():
		code = scp80.InsufficientSecurity
	case r.sd.counters[v] == scp80.MaxCounter:
		code = scp80.CounterBlocked
	case h.CNTR <= r.sd.counters[v]:
		code = scp80.CounterLow
	case h.SPI.Counter() == scp80.Next && h.CNTR != r.sd.counters[v]+1:
		code = scp80.CounterHigh
	default:
		// TS 102 225 V19.0.0 §5.1.4 and Annex A. Consume a valid counter
		// before application processing even if an APDU fails or the PoR is lost.
		r.sd.counters[v] = h.CNTR
		if r.kind == scp81.RAM && len(cmd.Data) > 0 && cmd.Data[0] == 0x81 {
			// A malformed trigger cannot initiate a session. The security
			// layer has already accepted the packet (TS 102 225 §5.2 table 5).
			if trigger, e := push.Parse(cmd.Data, r.sd.profile); e == nil {
				c.triggers = append(c.triggers, Request{r.sd.id, trigger})
			}
		} else {
			data, err = c.execute(ctx, r, v, cmd.Data, &c.afterSMS)
			if err != nil {
				return Delivery{}, err
			}
		}
	}
	if h.SPI.PoR() == scp80.NoPoR || h.SPI.PoR() == scp80.OnError && code == scp80.OK {
		return Delivery{}, c.resume(ctx, &c.afterSMS)
	}
	if code == scp80.CounterLow || code == scp80.CounterHigh || code == scp80.CounterBlocked {
		switch r.sd.replay {
		case Silent:
			return Delivery{}, nil
		case BareSecurityError:
			code = scp80.SecurityError
		}
	}
	delivery, err := r.sd.receipt(h, transport, code, data, originator)
	if err != nil {
		c.discardSMS()
	}
	return delivery, err
}

// TS 31.115 V19.0.0 §§4.1, 4.4–5 and §7. Status 0B has its own
// protected header and no application data. The MO packet is complete.
func (d *domain) receipt(h scp80.Header, transport scp80.Crypter, code scp80.Status, data []byte, originator string) (Delivery, error) {
	packet, err := scp80.SealResponse(h, code, data, transport, scp80.SMSPP)
	if err != nil {
		return Delivery{}, err
	}
	if !h.SPI.Submit() && len(packet)+3 <= smspp.MaxAck {
		return Delivery{Report: packet}, nil
	}
	opts := d.mo
	if opts.Destination == "" {
		opts.Destination = originator
	}
	parts, err := smspp.Submit(packet, opts)
	if err != nil {
		return Delivery{}, err
	}
	d.mo.MR += byte(len(parts))
	d.mo.Reference++
	if !d.mo.Ref16Bit {
		d.mo.Reference &= 255
	}
	out := Delivery{Submit: parts}
	if !h.SPI.Submit() {
		out.Report, err = scp80.SealResponse(h, scp80.ViaSubmit, nil, transport, scp80.SMSPP)
	}
	return out, err
}

func (c *Card) queue(p cat.Proactive) error {
	if err := c.terminal.QueueProactive(p); err != nil {
		return err
	}
	c.busy = true
	return nil
}

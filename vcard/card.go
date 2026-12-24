// Package vcard adds an in-memory OTA personality to go-uicc/sim. New
// attaches a CAT front end to the supplied filesystem. Each provisioned
// security domain owns its SCP80 keys, counters, applications and GP registry.
// It is a test card. State survives Reset but not process termination.
package vcard

import (
	"context"
	"errors"
	"sync"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-ota/push"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/scp81"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-ota/smspp"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/sim"
)

var ErrConfig = errors.New("vcard: invalid or ambiguous provisioning")

type ReplayPolicy byte

const (
	// ReportCounter returns the protected low, high or blocked status.
	ReportCounter ReplayPolicy = iota
	// BareSecurityError models cards returning unprotected status 06.
	BareSecurityError
	// Silent suppresses receipts on counter errors.
	Silent
)

// RFMRoute binds an RFM application to a file scope. App is the target of
// X-Admin-Targeted-Application (TS 102 225 V19.0.0 §8). ADF selects the
// application directory, or the shared MF when empty (TS 102 226 §§7.2–3).
type RFMRoute struct {
	App, ADF aid.AID
}

// Domain provisions one Security Domain. RAM targets this domain.
// TARs must be unique across the card.
// Each AES key set contains KIc, KID and DEK in that order. MACLengths
// defaults to eight bytes per version (TS 102 225 V19.0.0 §5.1.3.1).
type Domain struct {
	AID  aid.AID
	Keys []keyset.KeySet
	// TLSDEK is the optional key following this domain's active TLS PSK.
	TLSDEK        *keyset.DEK
	Counters      map[byte]uint64
	MACLengths    map[byte]int
	RAM           []aid.TAR
	RFM           map[aid.TAR]RFMRoute
	Replay        ReplayPolicy
	RequireCipher bool
	MO            smspp.Options
	Profile       push.CardProfile
	// Actions supplies EFRMA records 1 through 127 as complete proactive commands.
	Actions map[byte]cat.Proactive
}

type slot struct {
	keys      keyset.KeySet
	macLength int
	transport *scp80.SoftwareCrypter
}

// Called under Card.mu. PUT KEY replaces the entire slot, so a receipt
// in flight still uses the original cipher (TS 102 226 §8.2.1.5.0).
func (s *slot) crypter() (*scp80.SoftwareCrypter, error) {
	if s.transport != nil {
		return s.transport, nil
	}
	enc, mac := s.keys.Keys[0].Bytes(), s.keys.Keys[1].Bytes()
	defer clear(enc)
	defer clear(mac)
	c, err := scp80.NewAES(enc, mac)
	if err == nil {
		s.transport = c
	}
	return c, err
}

type domain struct {
	id   aid.AID
	keys map[byte]*slot
	// Keep the high-water mark even while a version is retired.
	counters     [16]uint64
	tlsDEK       *keyset.DEK
	active       *administration
	replay       ReplayPolicy
	confidential bool
	profile      push.CardProfile
	mo           smspp.Options
	actions      map[byte]cat.Proactive
	routes       map[aid.TAR]*route
	entries      map[aid.AID]registry.Entry
	data         map[uint16][]byte
}

type route struct {
	tar      aid.TAR
	sd       *domain
	kind     scp81.Kind
	app, adf aid.AID
	chain    *chain
	reserved bool // suspended SCP81 script, including between POST attempts
	cursor   cursor
}

// Card implements card.Transmitter and sim.SecurityDomain. Use Transmit
// for terminal APDUs. Do not register this domain on the filesystem card:
// sim holds its APDU lock throughout an ENVELOPE callback.
type Card struct {
	gate            chan struct{}
	files, terminal *sim.Card
	continuation    bool
	pending         *terminalResponse

	mu        sync.Mutex
	domains   map[aid.AID]*domain
	routes    map[aid.TAR]*route
	collector smspp.Collector
	afterSMS  scriptTail
	submits   int // queued SEND SHORT MESSAGE receipt segments awaiting FETCH
	busy      bool
	triggers  []Request
	epoch     uint64
}

// New copies provisioning data and takes exclusive use of files for its
// lifetime. The CAT card is separate so remote APDUs can run during ENVELOPE.
func New(files *sim.Card, domains ...Domain) (*Card, error) {
	if files == nil || len(domains) == 0 {
		return nil, ErrConfig
	}
	c := &Card{
		gate: make(chan struct{}, 1), files: files, terminal: sim.New(),
		domains: make(map[aid.AID]*domain), routes: make(map[aid.TAR]*route),
	}
	for _, d := range domains {
		if err := c.install(d); err != nil {
			for _, sd := range c.domains {
				if sd.tlsDEK != nil {
					sd.tlsDEK.Zero()
				}
				for _, k := range sd.keys {
					k.keys.Zero()
				}
			}
			return nil, err
		}
	}
	c.terminal.SetSecurityDomain(terminalDomain{c})
	return c, nil
}

func (c *Card) install(d Domain) error {
	if !d.AID.Valid() || c.domains[d.AID] != nil || d.Replay > Silent || len(d.RAM)+len(d.RFM) == 0 ||
		!d.MO.Ref16Bit && d.MO.Reference > 255 || d.Profile.Version > push.AmendBv12 {
		return ErrConfig
	}
	sd := &domain{
		id: d.AID, replay: d.Replay, confidential: d.RequireCipher,
		profile: d.Profile, mo: d.MO, keys: make(map[byte]*slot),
		actions: make(map[byte]cat.Proactive), routes: make(map[aid.TAR]*route),
		entries: make(map[aid.AID]registry.Entry), data: make(map[uint16][]byte),
	}
	c.domains[d.AID] = sd
	if d.TLSDEK != nil {
		v := *d.TLSDEK
		if v.Mode != keyset.TLSKeySet || v.Version.Protocol() != keyset.SCP81 || v.Key.Type() != keyset.AES || int(v.Key.ID()) != int(v.PSKID)+1 {
			return ErrConfig
		}
		b := v.Key.Bytes()
		clone, err := keyset.NewKey(v.Key.ID(), v.Key.Type(), b)
		clear(b)
		if err != nil {
			return ErrConfig
		}
		v.Key = clone
		sd.tlsDEK = &v
	}
	sd.entries[d.AID] = registry.Entry{AID: d.AID, HasState: true, State: registry.Secured, HasPrivileges: true, Privileges: registry.SecurityDomain}
	for i, p := range d.Actions {
		if i == 0 || i > 127 || script.ValidateAction(script.ImmediateAction, p) != nil {
			return ErrConfig
		}
		b, err := p.MarshalBinary()
		if err != nil || len(b) > 256 {
			return ErrConfig
		}
		copyP, err := cat.ParseProactive(b)
		if err != nil {
			return ErrConfig
		}
		sd.actions[i] = copyP
	}
	for _, ks := range d.Keys {
		v := byte(ks.Version)
		n := d.MACLengths[v]
		if n == 0 {
			n = 8
		}
		if ks.Version.Protocol() != keyset.SCP80 || v > 15 || len(ks.Keys) != 3 || sd.keys[v] != nil || d.Counters[v] > scp80.MaxCounter || n != 4 && n != 8 {
			return ErrConfig
		}
		s := &slot{keys: keyset.KeySet{Version: ks.Version}, macLength: n}
		sd.counters[v] = d.Counters[v]
		sd.keys[v] = s
		for i, key := range ks.Keys {
			if key.ID() != byte(i+1) || key.Type() != keyset.AES {
				return ErrConfig
			}
			b := key.Bytes()
			clone, err := keyset.NewKey(key.ID(), key.Type(), b)
			clear(b)
			if err != nil {
				return ErrConfig
			}
			s.keys.Keys = append(s.keys.Keys, clone)
		}
	}
	for v := range d.Counters {
		if sd.keys[v] == nil {
			return ErrConfig
		}
	}
	for v := range d.MACLengths {
		if sd.keys[v] == nil {
			return ErrConfig
		}
	}
	add := func(tar aid.TAR, kind scp81.Kind, app, adf aid.AID) error {
		if tar > 0xffffff || c.routes[tar] != nil || !app.Valid() || adf != "" && !adf.Valid() {
			return ErrConfig
		}
		r := &route{tar: tar, sd: sd, kind: kind, app: app, adf: adf}
		c.routes[tar] = r
		sd.routes[tar] = r
		return nil
	}
	for _, tar := range d.RAM {
		if err := add(tar, scp81.RAM, d.AID, ""); err != nil {
			return err
		}
	}
	// Multiple SMS TARs may identify the same application. An HTTP target
	// must resolve to one scope regardless of map iteration order.
	scopes := make(map[aid.AID]aid.AID, len(d.RFM))
	for tar, target := range d.RFM {
		if adf, ok := scopes[target.App]; ok && adf != target.ADF {
			return ErrConfig
		}
		scopes[target.App] = target.ADF
		if err := add(tar, scp81.RFM, target.App, target.ADF); err != nil {
			return err
		}
	}
	return nil
}

// Counter returns the last accepted CNTR. Absent domains and key versions
// are distinct from a provisioned counter at zero.
func (c *Card) Counter(id aid.AID, kvn byte) (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := c.domains[id]; d != nil && d.keys[kvn] != nil {
		return d.counters[kvn], true
	}
	return 0, false
}

// Reset clears volatile selections, pending messages and non-persistent
// SMS chains. It invalidates existing agents and ends SCP81 command
// sessions (Amendment B v1.1.3 §3.6). Keys, counters, EF contents and
// installed applications survive.
func (c *Card) Reset() {
	c.gate <- struct{}{}
	defer func() { <-c.gate }()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epoch++
	c.triggers = nil
	for _, d := range c.domains {
		if d.active != nil {
			d.active.cancel()
			d.active = nil
		}
	}
	c.discardSMS()
	c.submits = 0
	c.files.Reset()
	c.terminal.Reset()
	c.collector.Reset()
	c.continuation = false
	c.pending = nil
	c.busy = false
	for _, r := range c.routes {
		r.cursor = cursor{}
		r.reserved = false
		if r.chain != nil && r.chain.persistent && r.chain.kvn != 0 {
			r.chain.channel = 0
		} else {
			r.chain = nil
		}
	}
}

// Transmit routes toolkit APDUs and their GET RESPONSE continuations to
// CAT. Other terminal APDUs see the same files as remote RFM commands.
func (c *Card) Transmit(ctx context.Context, a apdu.Command) (apdu.Response, error) {
	if a.Case() == "" {
		return apdu.Response{}, apdu.ErrLength
	}
	select {
	case c.gate <- struct{}{}:
	case <-ctx.Done():
		return apdu.Response{}, ctx.Err()
	}
	defer func() { <-c.gate }()
	if err := ctx.Err(); err != nil {
		return apdu.Response{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	get := a.CLA == 0 && a.INS == apdu.INSGetResponse && c.continuation
	// ETSI TS 102 226 V19.0.0 §5.2.1.2. An intervening APDU would
	// discard the terminal's pending receipt, including after 6Cxx.
	if c.continuation {
		if !get {
			return status(apdu.SWBusy), nil
		}
		// Reject malformed requests before they consume the continuation
		// (ETSI TS 102 221 V18.4.0 §12.1.1.2, table 12.1).
		if a.P1 != 0 || a.P2 != 0 {
			return status(apdu.SWBadParameters), nil
		}
		if len(a.Data) != 0 || a.Le == 0 {
			return status(apdu.SWWrongLength), nil
		}
	}
	pending := c.pending
	c.pending = nil
	envelope := a.CLA == 0x80 && a.INS == apdu.INSEnvelope
	if !get && !envelope && c.submits == 0 {
		if err := c.resume(ctx, &c.afterSMS); err != nil {
			return apdu.Response{}, err
		}
	}
	if get || envelope || a.CLA == 0x80 && (a.INS == apdu.INSFetch || a.INS == apdu.INSTerminalResponse) {
		r, err := c.terminal.Transmit(ctx, a)
		if err != nil {
			return r, err
		}
		// The 62Fx warnings in TS 102 221 V18.4.0 table 10.9 do not reserve a receipt.
		sw1 := r.SW.SW1()
		c.continuation = sw1 == 0x61 || sw1 == 0x9e || sw1 == 0x9f || get && sw1 == 0x6c
		if a.INS == apdu.INSFetch && r.SW.Success() && c.submits > 0 {
			if p, err := cat.ParseProactive(r.Data); err == nil && p.Details.Type == cat.CmdSendSM {
				c.submits--
			}
		}
		if a.INS == apdu.INSTerminalResponse && r.SW.Success() {
			c.busy = r.SW.SW1() == 0x91
		}
		return r, nil
	}
	for _, r := range c.routes {
		if r.chain == nil || r.chain.channel == 0 {
			continue
		}
		ch := r.chain.channel
		if apdu.Channel(a.CLA) == ch || a.INS == apdu.INSManageChannel && a.P1 == 0x80 && int(a.P2) == ch {
			return status(apdu.SWChannelUnsupported), nil
		}
	}
	r, err := c.terminalFile(ctx, a, pending)
	if err == nil && r.SW == apdu.SWSuccess && c.busy {
		indication, e := c.terminal.Transmit(ctx, apdu.Command{CLA: 0x80, INS: apdu.INSStatus, P2: 12})
		if e != nil {
			return apdu.Response{}, e
		}
		if indication.SW.SW1() == 0x91 {
			r.SW = indication.SW
		}
	}
	return r, err
}

func status(sw apdu.StatusWord) apdu.Response { return apdu.Response{SW: sw} }
func success(data []byte) apdu.Response       { return apdu.Response{SW: apdu.SWSuccess, Data: data} }

// Package push builds ETSI TS 102 226 V19.0.0 §9 PUSH commands and
// GlobalPlatform Amendment B v1.1.3 §3.7 administration triggers with
// optional v1.2 DNS parameters (§3.11).
// An HTTPS trigger is itself application data (SGP.02 v4.3 §2.4.3.1).
package push

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gomaja-labs/go-ota/internal/tlv"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/ctlv"
)

var (
	ErrTrigger = errors.New("push: invalid trigger")
	ErrProfile = errors.New("push: incompatible card profile")
)

type Request byte

const (
	OpenBIP Request = iota + 1
	EstablishCATTP
	OpenTCP
	Identify
)

// PushCommand supplies the short APDU envelope of TS 102 226 V19.0.0
// §9.2.0. The requester provides the command-specific data (§§9.2.1–4).
func PushCommand(request Request, data []byte) (apdu.Command, error) {
	if request < OpenBIP || request > Identify || len(data) > 255 {
		return apdu.Command{}, ErrTrigger
	}
	return apdu.Command{CLA: 0x80, INS: 0xec, P1: 1, P2: byte(request), Data: bytes.Clone(data)}, nil
}

func ParseCommand(b []byte) (apdu.Command, error) {
	c, err := apdu.ParseCommand(b)
	if err != nil || c.CLA != 0x80 || c.INS != 0xec || c.P1 != 1 || c.Le != 0 || c.Extended {
		return apdu.Command{}, ErrTrigger
	}
	return PushCommand(Request(c.P2), c.Data)
}

type Version byte

const (
	AmendBv113 Version = iota
	AmendBv12
)

type CardProfile struct{ Version Version }

// Security selects a PSK by identity and key reference. It contains no key.
type Security struct {
	Identity          string
	KeyVersion, KeyID byte
}
type Retry struct {
	Count  uint16
	Delay  time.Duration
	Report []byte
}
type DNS struct {
	FQDN       string
	Connection []ctlv.TLV
}

// Trigger is a sparse override of the SD and issuer defaults. The empty
// trigger encodes as 81 00. DNS is only available for AmendBv12.
type Trigger struct {
	Connection         []ctlv.TLV
	Security           *Security
	Retry              *Retry
	Host, AgentID, URI string
	DNS                *DNS
}

// Connection derives the parameter objects from a CAT OPEN CHANNEL.
func Connection(o cat.OpenOptions) ([]ctlv.TLV, error) {
	p, err := cat.OpenChannel(1, o)
	if err != nil {
		return nil, err
	}
	return p.Objects, nil
}

func text(s string) bool {
	if len(s) > 65535 || strings.TrimSpace(s) != s {
		return false
	}
	for i := range len(s) {
		if s[i] < 32 || s[i] > 126 {
			return false
		}
	}
	return true
}

func connection(b []byte, tag byte, objects []ctlv.TLV) ([]byte, error) {
	if len(objects) == 0 {
		return b, nil
	}
	raw, err := ctlv.Marshal(objects)
	if err != nil || len(raw) > 255 {
		return nil, ErrTrigger
	}
	return tlv.Append(b, tag, raw), nil
}

// Encode uses Amendment B v1.1.3 table 3-3 and §§3.7.2–7, or v1.2
// table 3-3, §§3.8, 3.11.4 and 3.11.7 for the DNS-enabled profile.
func (v Trigger) Encode(p CardProfile) ([]byte, error) {
	if p.Version > AmendBv12 || v.DNS != nil && p.Version != AmendBv12 {
		return nil, ErrProfile
	}
	sd, err := connection(nil, 0x84, v.Connection)
	if err != nil {
		return nil, err
	}
	if s := v.Security; s != nil {
		if len(s.Identity) == 0 || len(s.Identity) > 255 || !utf8.ValidString(s.Identity) || s.KeyID == 0 {
			return nil, ErrTrigger
		}
		val := append([]byte{byte(len(s.Identity))}, s.Identity...)
		sd = tlv.Append(sd, 0x85, append(val, 2, s.KeyVersion, s.KeyID))
	}
	if r := v.Retry; r != nil {
		timer, err := cat.TimerExpiration(1, r.Delay)
		if err != nil || len(r.Report) > 120 {
			return nil, ErrTrigger
		}
		value := binary.BigEndian.AppendUint16(nil, r.Count)
		value = tlv.Append(value, 0xa5, timer.Objects[2].Value)
		sd = tlv.Append(sd, 0x86, append(value, r.Report...))
	}
	var post []byte
	for i, x := range []string{v.Host, v.AgentID, v.URI} {
		if !text(x) || i == 0 && strings.ContainsAny(x, " /?#@") || i == 2 && x != "" && (x[0] != '/' || strings.ContainsAny(x, " #")) {
			return nil, ErrTrigger
		}
		if x != "" {
			post = tlv.Append(post, 0x8a+byte(i), []byte(x))
		}
	}
	if len(post) > 0 {
		sd = tlv.Append(sd, 0x89, post)
	}
	var body []byte
	if len(sd) > 0 {
		body = tlv.Append(body, 0x83, sd)
	}
	if d := v.DNS; d != nil {
		var dns []byte
		if d.FQDN != "" {
			name, err := qname(d.FQDN)
			if err != nil {
				return nil, err
			}
			dns = tlv.Append(nil, 0xd6, name)
		}
		dns, err = connection(dns, 0xfa, d.Connection)
		if err != nil || len(dns) == 0 {
			return nil, ErrTrigger
		}
		body = tlv.Append(body, 0xb3, dns)
	}
	if len(body) > 65535 {
		return nil, ErrTrigger
	}
	return tlv.Append(nil, 0x81, body), nil
}

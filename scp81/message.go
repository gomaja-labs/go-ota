// Package scp81 implements the HTTP Administration Protocol shared by
// GlobalPlatform Amendment B v1.1.3 and v1.2 §§3.3–3.5. The codec has no
// transport dependencies.
// Server and Agent operate on already authenticated streams or establish
// the TLS 1.2 PSK profile using go-tls-psk.
package scp81

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/aid"
)

const (
	Protocol    = "globalplatform-remote-admin/1.0"
	RAMCommand  = "application/vnd.globalplatform.card-content-mgt;version=1.0"
	RAMResponse = "application/vnd.globalplatform.card-content-mgt-response;version=1.0"
	// ETSI TS 102 225 V19.0.0 §8.
	RFMCommand        = "application/vnd.etsi.scp.command-data;version=1.0"
	RFMResponse       = "application/vnd.etsi.scp.response-data;version=1.0"
	legacyRFMResponse = "application/vnd.etsi.scp.command-data-response;version=1.0"
	maxHead           = 16 << 10
	maxBody           = 16 << 20
	maxOverhead       = 1 << 20
)

var (
	ErrHTTP        = errors.New("scp81: invalid HTTP/1.1 administration message")
	ErrNeedMore    = errors.New("scp81: incomplete message")
	ErrContinue    = errors.New("scp81: send 100 Continue before reading body")
	ErrExpectation = errors.New("scp81: unsupported expectation")
	ErrLimit       = errors.New("scp81: message or session exceeds configured limit")
	ErrSession     = errors.New("scp81: inconsistent session state")
)

type Kind byte

const (
	RAM Kind = iota + 1
	RFM
)

type ScriptStatus string

const (
	Delivered          ScriptStatus = "ok"
	UnknownApplication ScriptStatus = "unknown-application"
	NotSecurityDomain  ScriptStatus = "not-a-security-domain"
	SecurityError      ScriptStatus = "security-error"
)

// Profile controls sending. Receivers accept either framing unless SGP02
// requires chunked bodies, an ISD-R agent identifier and indefinite scripts
// (GSMA SGP.02 v4.3 §§2.4.4.2–4). Limits default to 16 MiB and 1024 rounds.
type Profile struct {
	Chunked, SGP02    bool
	LegacyRFMResponse bool
	// ReportUnknownTemplate lets a receiving SGP.02 application report
	// Bad Format for an unknown command template (TS 102 226 §5.2.2).
	// The application must reject the tag without executing any commands.
	// Senders and recognized templates retain strict profile validation.
	ReportUnknownTemplate         bool
	ChunkSize, MaxBody, MaxRounds int
}

func (p Profile) bodyLimit() int {
	if p.MaxBody <= 0 {
		return maxBody
	}
	return min(p.MaxBody, maxBody)
}

func (p Profile) rounds() int {
	if p.MaxRounds > 0 {
		return p.MaxRounds
	}
	return 1024
}

// Message represents a POST (Code 0) or an HTTP response. Kind identifies
// the application of a nonempty binary Body. Target is a binary AID.
// A 1xx response is interim. An empty NextURI on a final response ends the
// session even when Code is 200. Close signals the last exchange (RFC 9112 §9.6).
type Message struct {
	Code                   int
	Host, URI, From        string
	Resume, ExpectContinue bool
	ScriptStatus           ScriptStatus
	NextURI                string
	Target                 aid.AID
	Kind                   Kind
	Chunked                bool
	Close                  bool
	Body                   []byte
}

// Target encodes the RID separately, preserving all leading zeroes
// (Amendment B v1.1.3 §3.4.2).
func Target(id aid.AID) (string, error) {
	if !id.Valid() {
		return "", ErrHTTP
	}
	s := id.String()
	return "//aid/" + s[:10] + "/" + s[10:], nil
}
func ParseTarget(s string) (aid.AID, error) {
	if !strings.HasPrefix(s, "//aid/") || len(s) < 17 || s[16] != '/' {
		return "", ErrHTTP
	}
	id, err := aid.FromHex(s[6:16] + s[17:])
	if err != nil {
		return "", ErrHTTP
	}
	return id, nil
}

// ISDRIdentity returns the fully qualified random-PSK identity in
// SGP.02 v4.3 §2.4.4.1 table 4. The TLS identity contains ASCII hex,
// including the packed decimal EID, and is visible in the handshake.
func ISDRIdentity(eid string, keyID, keyVersion byte) (string, error) {
	if !decimal(eid) || len(eid) != 32 || keyID == 0 || keyVersion < 0x40 || keyVersion > 0x4f {
		return "", ErrSession
	}
	return fmt.Sprintf("8001028110%s4F10%s8201%02X8301%02X", eid, aid.ISDR.String(), keyID, keyVersion), nil
}

// ISDRFrom constructs the two-part Agent ID in SGP.02 v4.3 §2.4.4.2.
func ISDRFrom(eid string) (string, error) {
	if len(eid) != 32 || !decimal(eid) {
		return "", ErrHTTP
	}
	a, err := Target(aid.ISDR)
	if err != nil {
		return "", err
	}
	return "//se-id/eid/" + eid + ";//aa-id" + a[1:], nil
}
func validAgent(s string) bool {
	if !strings.HasPrefix(s, "//se-id/eid/") {
		return false
	}
	eid, tail, ok := strings.Cut(strings.TrimPrefix(s, "//se-id/eid/"), ";//aa-id/")
	if !ok || len(eid) != 32 || !decimal(eid) {
		return false
	}
	id, err := ParseTarget("//" + tail)
	return err == nil && id == aid.ISDR
}

func decimal(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func host(s string) bool {
	if s == "" || len(s) > 261 {
		return false
	}
	var port string
	if s[0] == '[' {
		x, tail, ok := strings.Cut(s[1:], "]")
		ip, err := netip.ParseAddr(x)
		if !ok || err != nil || !ip.Is6() || ip.Zone() != "" {
			return false
		}
		if tail == "" {
			return true
		}
		if tail[0] != ':' {
			return false
		}
		port = tail[1:]
	} else {
		name, p, found := strings.Cut(s, ":")
		name = strings.TrimSuffix(name, ".")
		if name == "" || len(name) > 253 {
			return false
		}
		for label := range strings.SplitSeq(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return false
			}
			for i := range len(label) {
				if !alnum(label[i]) && label[i] != '-' {
					return false
				}
			}
		}
		if !found {
			return true
		}
		port = p
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0 && decimal(port)
}

func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }
func isHex(c byte) bool { return c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c >= '0' && c <= '9' }

// Only origin-form is admitted in this direct POST profile, RFC 9112
// §3.2.1 and RFC 3986 §§2.1, 3.3–4. Preserve the path and query verbatim.
// There is no proxy routing, CONNECT or Upgrade (RFC 9931 §8).
func uri(s string) bool {
	if len(s) == 0 || s[0] != '/' || len(s) > 8192 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		} else if !alnum(s[i]) && !strings.ContainsRune("-._~!$&'()*+,;=:@/?", rune(s[i])) {
			return false
		}
	}
	return true
}

func (p Profile) media(m Message) string {
	switch m.Kind {
	case RAM:
		if m.Code == 0 {
			return RAMResponse
		}
		return RAMCommand
	case RFM:
		if m.Code != 0 {
			return RFMCommand
		}
		if p.LegacyRFMResponse {
			return legacyRFMResponse
		}
		return RFMResponse
	}
	return ""
}

// RFC 9110 §15.2 and RFC 9112 §6.3. All 1xx messages end at the
// header boundary, including status codes unknown to this profile.
func informational(code int) bool { return code >= 100 && code < 200 }

func (p Profile) validate(m Message, hasBody bool) error {
	if m.Close && (informational(m.Code) || m.NextURI != "") {
		return ErrHTTP
	}
	if hasBody != (m.Kind == RAM || m.Kind == RFM) || !hasBody && m.Kind != 0 || m.Chunked && !hasBody || hasBody && p.SGP02 && !m.Chunked {
		return ErrHTTP
	}
	if m.Code == 0 {
		if m.NextURI != "" || m.Target != "" || !host(m.Host) || !uri(m.URI) || m.From == "" || len(m.From) > 4096 || !fieldValue(m.From) || m.From != strings.Trim(m.From, " \t") || p.SGP02 && !validAgent(m.From) {
			return ErrHTTP
		}
		if m.ExpectContinue && !hasBody || hasBody != (m.ScriptStatus == Delivered) {
			return ErrHTTP
		}
		switch m.ScriptStatus {
		case "", Delivered, UnknownApplication, NotSecurityDomain, SecurityError:
		default:
			return ErrHTTP
		}
		return nil
	}
	if m.Host != "" || m.URI != "" || m.From != "" || m.Resume || m.ExpectContinue || m.ScriptStatus != "" {
		return ErrHTTP
	}
	if m.NextURI != "" && !uri(m.NextURI) || m.Target != "" && (!m.Target.Valid() || !hasBody) {
		return ErrHTTP
	}
	switch {
	case informational(m.Code):
		if m.NextURI != "" || hasBody {
			return ErrHTTP
		}
	case m.Code == 204:
		if hasBody {
			return ErrHTTP
		}
	case m.Code == 200:
		// TS 102 225 V19.0.0 §8 makes the RFM target mandatory. RAM
		// defaults to the domain authenticating TLS (Amendment B §3.4.2).
		if !hasBody || m.Kind == RFM && m.Target == "" {
			return ErrHTTP
		}
	default:
		return ErrHTTP
	}
	return nil
}

func (p Profile) checkBody(m Message, incoming bool) error {
	if len(m.Body) > p.bodyLimit() {
		return ErrLimit
	}
	if len(m.Body) == 0 {
		if m.Kind != 0 {
			return ErrHTTP
		}
		return nil
	}
	if p.SGP02 {
		if m.Code == 0 {
			if _, err := script.ParseResponse(script.Indefinite, m.Body); err != nil {
				return ErrHTTP
			}
		} else {
			if incoming && p.ReportUnknownTemplate && m.Body[0] != 0xaa && m.Body[0] != 0xae {
				return nil
			}
			s, err := script.Parse(m.Body)
			if err != nil || s.Format != script.Indefinite {
				return ErrHTTP
			}
		}
	}
	return nil
}

func (m Message) MarshalBinary() ([]byte, error) { return (Profile{}).Marshal(m) }

// Marshal emits just the mandatory initial headers. No entity headers
// are written on 1xx or 204 (RFC 9110 §§8.6, 15.2, 15.3.5, RFC 9112 §6.1).
func (p Profile) Marshal(m Message) ([]byte, error) {
	if len(m.Body) > 0 && (p.Chunked || p.SGP02) {
		m.Chunked = true
	}
	if err := p.validate(m, len(m.Body) > 0); err != nil {
		return nil, err
	}
	if err := p.checkBody(m, false); err != nil {
		return nil, err
	}
	if informational(m.Code) {
		// The reason phrase is optional (RFC 9112 §4).
		var reason string
		switch m.Code {
		case 100:
			reason = "Continue"
		case 103:
			reason = "Early Hints"
		}
		return fmt.Appendf(nil, "HTTP/1.1 %d %s\r\n\r\n", m.Code, reason), nil
	}
	var b strings.Builder
	field := func(k, v string) {
		if v != "" {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	switch m.Code {
	case 0:
		b.WriteString("POST ")
		b.WriteString(m.URI)
		b.WriteString(" HTTP/1.1\r\n")
		field("Host", m.Host)
	case 200:
		b.WriteString("HTTP/1.1 200 OK\r\n")
	case 204:
		b.WriteString("HTTP/1.1 204 No Content\r\n")
	}
	field("X-Admin-Protocol", Protocol)
	if m.Close {
		field("Connection", "close")
	}
	field("X-Admin-From", m.From)
	field("X-Admin-Next-URI", m.NextURI)
	if m.Target != "" {
		s, err := Target(m.Target)
		if err != nil {
			return nil, err
		}
		field("X-Admin-Targeted-Application", s)
	}
	field("Content-Type", p.media(m))
	if len(m.Body) != 0 {
		if m.Chunked {
			field("Transfer-Encoding", "chunked")
		} else {
			field("Content-Length", strconv.Itoa(len(m.Body)))
		}
	}
	field("X-Admin-Script-Status", string(m.ScriptStatus))
	if m.Resume {
		field("X-Admin-Resume", "true")
	}
	if m.ExpectContinue {
		field("Expect", "100-continue")
	}
	b.WriteString("\r\n")
	if b.Len() > maxHead {
		return nil, ErrLimit
	}
	out := []byte(b.String())
	if !m.Chunked {
		return append(out, m.Body...), nil
	}
	size := p.ChunkSize
	if size <= 0 {
		size = 4096
	}
	body := m.Body
	for len(body) > 0 {
		n := min(len(body), size)
		out = strconv.AppendInt(out, int64(n), 16)
		out = append(out, '\r', '\n')
		out = append(out, body[:n]...)
		out = append(out, '\r', '\n')
		body = body[n:]
		if len(out)-(len(m.Body)-len(body))-b.Len() > maxOverhead-5 {
			return nil, ErrLimit
		}
	}
	return append(out, "0\r\n\r\n"...), nil
}

// HTTPError is a final error status from the peer. The session ends here.
type HTTPError struct{ Code int }

func (e *HTTPError) Error() string { return fmt.Sprintf("scp81: HTTP peer returned %d", e.Code) }

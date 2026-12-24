package scp81

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
)

// Decoder accepts arbitrary fragments. Feed returns ErrNeedMore while
// incomplete, or ErrContinue once on receipt of a valid Expect header
// before its body. On ErrContinue the returned message contains the headers
// for the acceptance decision. Feed(nil) drains buffered bytes after a complete message.
// Discard the decoder and connection on every other error.
type Decoder struct {
	Profile Profile
	buf     []byte
	state   parser
	failed  error
}

func (d *Decoder) Buffered() int { return len(d.buf) }

func (d *Decoder) Feed(data []byte) (Message, error) {
	if d.failed != nil {
		return Message{}, d.failed
	}
	if len(data) > maxHead+maxOverhead+d.Profile.bodyLimit()+65536-len(d.buf) {
		d.failed = ErrLimit
		return Message{}, d.failed
	}
	d.buf = append(d.buf, data...)
	m, n, err := d.state.step(d.Profile, d.buf)
	if err != nil {
		if !errors.Is(err, ErrNeedMore) && !errors.Is(err, ErrContinue) {
			d.failed = err
		}
		return m, err
	}
	d.state = parser{}
	// Complete bodies own their storage. Leave any pipelined frame intact.
	clear(d.buf[:n])
	d.buf = d.buf[n:]
	if len(d.buf) == 0 {
		d.buf = nil
	}
	return m, nil
}

// Decode consumes one message and reports the number of wire octets used.
func Decode(raw []byte) (Message, int, error) {
	var s parser
	return s.step(Profile{}, raw)
}

// Parse requires one complete message, without a second message or tail.
func (p Profile) Parse(raw []byte) (Message, error) {
	var s parser
	m, n, err := s.step(p, raw)
	if err != nil {
		return Message{}, err
	}
	if n != len(raw) {
		return Message{}, ErrHTTP
	}
	return m, nil
}

type parser struct {
	m                Message
	start, pos, scan int
	length           int
	trailer          bool
}

func (s *parser) step(p Profile, b []byte) (Message, int, error) {
	if s.start == 0 {
		stop := min(len(b), maxHead)
		end := bytes.Index(b[s.scan:stop], []byte("\r\n\r\n"))
		if end < 0 {
			if stop == maxHead {
				return Message{}, 0, ErrLimit
			}
			s.scan = max(0, stop-3)
			return Message{}, 0, ErrNeedMore
		}
		end += s.scan
		m, n, err := parseHead(p, string(b[:end]))
		if err != nil {
			return Message{}, 0, err
		}
		s.start = end + 4
		s.pos, s.scan = s.start, s.start
		s.m, s.length = m, n
		if m.ExpectContinue && len(b) == s.start {
			return m, 0, ErrContinue
		}
	}
	if !s.m.Chunked {
		if len(b)-s.pos < s.length {
			return Message{}, 0, ErrNeedMore
		}
		s.m.Body = bytes.Clone(b[s.pos : s.pos+s.length])
		s.pos += s.length
	} else if err := s.chunks(p, b); err != nil {
		return Message{}, 0, err
	}
	if err := p.checkBody(s.m, true); err != nil {
		return Message{}, 0, err
	}
	return s.m, s.pos, nil
}

func token(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !alnum(s[i]) && !strings.ContainsRune("!#$%&'*+-.^_\x60|~", rune(s[i])) {
			return false
		}
	}
	return true
}

// RFC 9110 §5.5 and RFC 9112 Errata 7744. Treat obs-text as opaque
// octets. Bare CR, LF and control bytes are never allowed.
func fieldValue(v string) bool {
	for i := range len(v) {
		if v[i] < 0x20 && v[i] != '\t' || v[i] == 0x7f {
			return false
		}
	}
	return true
}

func field(line string) (string, string, error) {
	k, v, ok := strings.Cut(line, ":")
	if !ok || !token(k) || !fieldValue(v) {
		return "", "", ErrHTTP
	}
	return strings.ToLower(k), strings.Trim(v, " \t"), nil
}

func startLine(line string) (Message, error) {
	a, b, ok := strings.Cut(line, " ")
	if !ok {
		return Message{}, ErrHTTP
	}
	x, y, ok := strings.Cut(b, " ")
	if !ok || !fieldValue(y) {
		return Message{}, ErrHTTP
	}
	if a == "POST" && y == "HTTP/1.1" && uri(x) {
		return Message{URI: x}, nil
	}
	if a != "HTTP/1.1" || len(x) != 3 || !decimal(x) {
		return Message{}, ErrHTTP
	}
	code, _ := strconv.Atoi(x)
	if code >= 400 && code <= 599 {
		return Message{}, &HTTPError{code}
	}
	if !informational(code) && code != 200 && code != 204 {
		return Message{}, ErrHTTP
	}
	return Message{Code: code}, nil
}

func relevant(k string) bool {
	switch k {
	case "host", "expect", "content-length", "transfer-encoding", "content-type", "content-encoding", "upgrade", "connection", "scws-next-uri",
		"x-admin-protocol", "x-admin-from", "x-admin-resume", "x-admin-script-status", "x-admin-next-uri", "x-admin-targeted-application":
		return true
	}
	return false
}

// Protocol tokens and media names are ASCII (RFC 9110 §§5.6.2, 8.3.1).
// Unicode folding alone would accept non-ASCII aliases of K and S.
func equalASCII(got, ascii string) bool {
	return len(got) == len(ascii) && strings.EqualFold(got, ascii)
}

func parseHead(p Profile, raw string) (Message, int, error) {
	first, rest, _ := strings.Cut(raw, "\r\n")
	m, err := startLine(first)
	if err != nil {
		return Message{}, 0, err
	}
	h := map[string]string{}
	if rest != "" {
		for line := range strings.SplitSeq(rest, "\r\n") {
			k, v, err := field(line)
			if err != nil {
				return Message{}, 0, err
			}
			if !relevant(k) {
				continue
			}
			if k == "scws-next-uri" {
				k = "x-admin-next-uri"
			}
			if _, duplicate := h[k]; duplicate || v == "" {
				return Message{}, 0, ErrHTTP
			}
			h[k] = v
		}
	}
	if h["upgrade"] != "" || h["content-encoding"] != "" {
		return Message{}, 0, ErrHTTP
	}
	m.Close = equalASCII(h["connection"], "close")
	if conn := h["connection"]; conn != "" && !m.Close && !equalASCII(conn, "keep-alive") {
		return Message{}, 0, ErrHTTP
	}
	if !informational(m.Code) && h["x-admin-protocol"] != Protocol {
		return Message{}, 0, ErrHTTP
	}
	if informational(m.Code) && h["x-admin-protocol"] != "" {
		return Message{}, 0, ErrHTTP
	}
	m.From, m.Host = h["x-admin-from"], h["host"]
	m.NextURI = h["x-admin-next-uri"]
	if a := h["x-admin-targeted-application"]; a != "" {
		m.Target, err = ParseTarget(a)
		if err != nil {
			return Message{}, 0, err
		}
	}
	m.ScriptStatus = ScriptStatus(h["x-admin-script-status"])
	if r := h["x-admin-resume"]; r != "" {
		if r != "true" {
			return Message{}, 0, ErrHTTP
		}
		m.Resume = true
	}
	if e := h["expect"]; e != "" {
		if !equalASCII(e, "100-continue") {
			return Message{}, 0, ErrExpectation
		}
		m.ExpectContinue = true
	}
	if typ := h["content-type"]; typ != "" {
		for _, kind := range []Kind{RAM, RFM} {
			candidate := m
			candidate.Kind = kind
			if matchMedia(typ, p.media(candidate)) {
				m.Kind = kind
				break
			}
		}
		if m.Kind == 0 {
			return Message{}, 0, ErrHTTP
		}
	}
	// Fail closed on ambiguous or unsupported framing (RFC 9112 §§6.1–3).
	cl, te := h["content-length"], h["transfer-encoding"]
	if cl != "" && te != "" || (informational(m.Code) || m.Code == 204) && (cl != "" || te != "" || m.Kind != 0) {
		return Message{}, 0, ErrHTTP
	}
	n := 0
	if te != "" {
		if !equalASCII(te, "chunked") {
			return Message{}, 0, ErrHTTP
		}
		m.Chunked = true
	} else if cl != "" {
		if !decimal(cl) {
			return Message{}, 0, ErrHTTP
		}
		length, err := strconv.ParseUint(cl, 10, 32)
		if err != nil || length > uint64(p.bodyLimit()) {
			return Message{}, 0, ErrLimit
		}
		n = int(length)
	}
	if err := p.validate(m, n != 0 || m.Chunked); err != nil {
		return Message{}, 0, err
	}
	return m, n, nil
}

func matchMedia(got, want string) bool {
	media, params, ok := strings.Cut(got, ";")
	expected, _, _ := strings.Cut(want, ";")
	if !ok || !equalASCII(strings.TrimRight(media, " \t"), expected) {
		return false
	}
	name, value, ok := strings.Cut(strings.Trim(params, " \t"), "=")
	return ok && equalASCII(name, "version") && (value == "1.0" || value == "\"1.0\"")
}

package scp81

import (
	"bytes"
	"strconv"
	"strings"
)

// chunks keeps a cursor across reads. Size lines and cumulative framing
// are bounded independently of payload (RFC 9112 §§7.1–7.1.2).
func (s *parser) chunks(p Profile, b []byte) error {
	for {
		if s.length > 0 {
			if len(b)-s.pos < s.length+2 {
				return ErrNeedMore
			}
			end := s.pos + s.length
			if b[end] != '\r' || b[end+1] != '\n' {
				return ErrHTTP
			}
			s.m.Body = append(s.m.Body, b[s.pos:end]...)
			s.pos = end + 2
			s.scan = s.pos
			s.length = 0
		}
		if s.pos-s.start-len(s.m.Body) > maxOverhead {
			return ErrLimit
		}
		limit := min(len(b), s.pos+8192)
		i := bytes.Index(b[s.scan:limit], []byte("\r\n"))
		if i < 0 {
			if limit-s.pos >= 8192 {
				return ErrLimit
			}
			s.scan = max(s.pos, limit-1)
			return ErrNeedMore
		}
		end := s.scan + i
		line := string(b[s.pos:end])
		s.pos = end + 2
		s.scan = s.pos
		if s.trailer {
			if line == "" {
				// The final CRLF is part of the framing (RFC 9112 §7.1).
				if s.pos-s.start-len(s.m.Body) > maxOverhead {
					return ErrLimit
				}
				return nil
			}
			name, _, err := field(line)
			if err != nil || relevant(name) || strings.HasPrefix(name, "x-admin-") || name == "trailer" {
				return ErrHTTP
			}
			continue
		}
		n, err := chunkSize(line)
		if err != nil {
			return err
		}
		if n > p.bodyLimit()-len(s.m.Body) {
			return ErrLimit
		}
		s.length = n
		if n == 0 {
			s.trailer = true
		}
	}
}

func chunkSize(line string) (int, error) {
	i := 0
	for i < len(line) && isHex(line[i]) {
		i++
	}
	if i == 0 || !extensions(line[i:]) {
		return 0, ErrHTTP
	}
	n, err := strconv.ParseUint(line[:i], 16, 32)
	if err != nil || n > maxBody {
		return 0, ErrLimit
	}
	return int(n), nil
}

func skipSpace(s string) string { return strings.TrimLeft(s, " \t") }

func word(s string) (string, bool) {
	n := 0
	for n < len(s) && token(s[n:n+1]) {
		n++
	}
	return s[n:], n != 0
}

func quoted(s string) (string, bool) {
	for i := 1; i < len(s); i++ {
		if s[i] == '"' {
			return s[i+1:], true
		}
		if s[i] == '\\' {
			i++
			if i == len(s) {
				break
			}
		}
		if !fieldValue(s[i : i+1]) {
			break
		}
	}
	return "", false
}

// Ignore extension values only after validating their grammar.
func extensions(s string) bool {
	for len(s) > 0 {
		var ok bool
		s, ok = strings.CutPrefix(skipSpace(s), ";")
		if !ok {
			return false
		}
		s, ok = word(skipSpace(s))
		if !ok {
			return false
		}
		if tail, has := strings.CutPrefix(skipSpace(s), "="); has {
			s = skipSpace(tail)
			if strings.HasPrefix(s, "\"") {
				s, ok = quoted(s)
			} else {
				s, ok = word(s)
			}
			if !ok {
				return false
			}
		}
	}
	return true
}

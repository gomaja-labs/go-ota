package push

import (
	"bytes"
	"encoding/binary"
	"strings"
	"time"

	"github.com/gomaja-labs/go-ota/internal/tlv"
	"github.com/gomaja-labs/go-uicc/ctlv"
)

func fields(raw []byte, allowed ...byte) (map[byte][]byte, error) {
	m := make(map[byte][]byte)
	for len(raw) > 0 {
		t, v, r, ok := tlv.Take(raw)
		if !ok || !bytes.Contains(allowed, []byte{t}) || len(v) == 0 || m[t] != nil {
			return nil, ErrTrigger
		}
		m[t] = v
		raw = r
	}
	return m, nil
}

func Parse(b []byte, p CardProfile) (Trigger, error) {
	tag, body, rest, ok := tlv.Take(b)
	if !ok || tag != 0x81 || len(rest) != 0 || len(body) > 65535 {
		return Trigger{}, ErrTrigger
	}
	top, err := fields(body, 0x83, 0xb3)
	if err != nil {
		return Trigger{}, err
	}
	if p.Version > AmendBv12 || p.Version != AmendBv12 && top[0xb3] != nil {
		return Trigger{}, ErrProfile
	}
	sd, err := fields(top[0x83], 0x84, 0x85, 0x86, 0x89)
	if err != nil {
		return Trigger{}, err
	}
	post, err := fields(sd[0x89], 0x8a, 0x8b, 0x8c)
	if err != nil {
		return Trigger{}, err
	}
	t := Trigger{Host: string(post[0x8a]), AgentID: string(post[0x8b]), URI: string(post[0x8c])}
	if x := sd[0x84]; x != nil {
		if len(x) > 255 {
			return Trigger{}, ErrTrigger
		}
		t.Connection, err = ctlv.Parse(x)
		if err != nil {
			return Trigger{}, err
		}
	}
	if x := sd[0x85]; x != nil {
		n := int(x[0])
		if n == 0 || len(x) != n+4 || x[n+1] != 2 {
			return Trigger{}, ErrTrigger
		}
		t.Security = &Security{Identity: string(x[1 : n+1]), KeyVersion: x[n+2], KeyID: x[n+3]}
	}
	if x := sd[0x86]; x != nil {
		if len(x) < 7 || x[2]&0x7f != 0x25 || x[3] != 3 {
			return Trigger{}, ErrTrigger
		}
		var d time.Duration
		for i, v := range x[4:7] {
			if v&15 > 9 || v>>4 > 9 || i > 0 && v&15 >= 6 {
				return Trigger{}, ErrTrigger
			}
			d = d*60 + time.Duration(v&15*10+v>>4)
		}
		t.Retry = &Retry{Count: binary.BigEndian.Uint16(x), Delay: d * time.Second, Report: bytes.Clone(x[7:])}
	}
	if x := top[0xb3]; x != nil {
		dns, err := fields(x, 0xd6, 0xfa)
		if err != nil {
			return Trigger{}, err
		}
		t.DNS = &DNS{}
		if name := dns[0xd6]; name != nil {
			t.DNS.FQDN, err = parseName(name)
			if err != nil {
				return Trigger{}, err
			}
		}
		if params := dns[0xfa]; params != nil {
			if len(params) > 255 {
				return Trigger{}, ErrTrigger
			}
			t.DNS.Connection, err = ctlv.Parse(params)
			if err != nil {
				return Trigger{}, err
			}
		}
	}
	if _, err = t.Encode(p); err != nil {
		return Trigger{}, err
	}
	return t, nil
}

// GP Amendment B v1.2 §3.11.4 requires uncompressed QNAME syntax
// (RFC 1035 §§2.3.4, 4.1.2). This profile accepts ASCII host labels.
func qname(s string) ([]byte, error) {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return nil, ErrTrigger
	}
	var b []byte
	for part := range strings.SplitSeq(s, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return nil, ErrTrigger
		}
		for _, c := range part {
			if c != '-' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
				return nil, ErrTrigger
			}
		}
		b = append(append(b, byte(len(part))), part...)
	}
	return append(b, 0), nil
}
func parseName(b []byte) (string, error) {
	if len(b) > 255 {
		return "", ErrTrigger
	}
	var labels []string
	for len(b) > 1 {
		n := int(b[0])
		if n < 1 || n > 63 || len(b) < n+2 || bytes.IndexByte(b[1:n+1], '.') >= 0 {
			return "", ErrTrigger
		}
		labels = append(labels, string(b[1:1+n]))
		b = b[1+n:]
	}
	if len(b) != 1 || b[0] != 0 || len(labels) == 0 {
		return "", ErrTrigger
	}
	return strings.Join(labels, "."), nil
}

package scp81

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gomaja-labs/go-ota/script"
	tlspsk "github.com/gomaja-labs/go-tls-psk"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/apdu"
)

// Break the TCP transport after receiving the script result. The next
// exchange needs a new handshake and the old HTTP result, with no second
// local execution (Amendment B v1.1.3 §3.5, SGP.02 v4.3 §2.4.4.1).
func TestPSKResumeLostAcknowledgement(t *testing.T) {
	const eid = "89001012012341234012345678901224"
	from, err := ISDRFrom(eid)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := ISDRIdentity(eid, 1, 0x40)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x5c}, 16)
	command, err := script.New(script.Indefinite).APDU(apdu.Command{CLA: 0x80, INS: 0xca, P2: 0xe0, Le: 256}).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	result, err := (script.Response{Format: script.Indefinite, APDUs: []apdu.Response{{SW: 0x9000, Data: []byte{0xe0, 0}}}}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range []uint16{0x00ae, 0x00a8} {
		t.Run(fmt.Sprintf("%04X", suite), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			var handshakes, executions, posts int
			sc := &tlspsk.Config{CipherSuites: []uint16{suite}, PSKLength: len(key), LookupPSK: func(_ context.Context, id []byte) (tlspsk.PSKResult, error) {
				if string(id) != identity {
					return tlspsk.PSKResult{}, nil
				}
				handshakes++
				return tlspsk.PSKResult{Keys: [][]byte{key}}, nil
			}}
			cc := &tlspsk.Config{CipherSuites: []uint16{suite}, Identity: []byte(identity), PSK: key, MaxFragmentLength: 512}
			cfg := Profile{SGP02: true, ChunkSize: 3}
			a := Agent{Host: "ras.example", URI: "/init", From: from, Profile: cfg, ExpectContinue: true, Execute: func(_ context.Context, m Message) (Result, error) {
				executions++
				if m.Target != aid.ISDR || m.Kind != RAM || !bytes.Equal(m.Body, command) {
					return Result{}, ErrSession
				}
				return Result{Body: result}, nil
			}}
			lost := errors.New("response lost")
			for round := range 2 {
				s, c := tcpPair(t)
				h := func(_ context.Context, p Principal, r Message) (Message, error) {
					posts++
					if p.Identity != identity || p.CipherSuite != suite || p.MaxFragmentLength != 512 || r.From != from || r.Resume != (round == 1) {
						return Message{}, ErrSession
					}
					if posts == 1 {
						if r.URI != "/init" || r.ScriptStatus != "" {
							return Message{}, ErrSession
						}
						return Message{Code: 200, Kind: RAM, Target: aid.ISDR, NextURI: "/result", Body: command}, nil
					}
					if r.URI != "/result" || r.ScriptStatus != Delivered || !r.ExpectContinue || !r.Chunked || !bytes.Equal(r.Body, result) {
						return Message{}, ErrSession
					}
					if round == 0 {
						_ = s.Close()
						return Message{}, lost
					}
					return Message{Code: 204}, nil
				}
				done := make(chan error, 1)
				go func() { done <- (Server{Profile: cfg}).ServePSK(ctx, s, sc, h) }()
				agentErr := a.RunPSK(ctx, c, cc)
				serverErr := <-done
				if round == 0 {
					if agentErr == nil || !errors.Is(serverErr, lost) {
						t.Fatal(agentErr, serverErr)
					}
				} else if agentErr != nil || serverErr != nil {
					t.Fatal(agentErr, serverErr)
				}
			}
			if handshakes != 2 || executions != 1 || posts != 3 {
				t.Fatal(handshakes, executions, posts)
			}
		})
	}
}

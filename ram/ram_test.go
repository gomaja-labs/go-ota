package ram

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja-labs/go-gp-card/cap"
	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/registry"
	"github.com/gomaja-labs/go-ota/internal/testkit"
	"github.com/gomaja-labs/go-ota/script"
)

func TestLoadAndInstall(t *testing.T) {
	raw := testkit.CAP(t)
	f, err := cap.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{64, 98, 113, 128, 255, 512, 1024} {
		for _, indef := range []bool{false, true} {
			scripts, err := LoadAndInstall(raw, InstallParams{Indefinite: indef, Instance: testkit.Instance}, limit)
			if err != nil {
				t.Fatal(limit, err)
			}
			var loaded []byte
			var ins []byte
			block := 0
			last := false
			for i, s := range scripts {
				b, err := s.MarshalBinary()
				if err != nil || len(b) > limit {
					t.Fatalf("%d: %d %v", limit, len(b), err)
				}
				if len(scripts) > 1 {
					kind := script.More
					if i == 0 {
						kind = script.First
					} else if i == len(scripts)-1 {
						kind = script.Last
					}
					if s.Commands[0].Tag != script.Chaining || s.Commands[0].Value[0] != kind {
						t.Fatal("chain")
					}
				}
				for _, c := range s.Commands {
					if c.Tag == script.CAPDU {
						a := c.APDU
						ins = append(ins, a.INS)
						if a.INS == 0xe8 {
							if last || int(a.P2) != block {
								t.Fatal(a)
							}
							loaded = append(loaded, a.Data...)
							block++
							last = a.P1 == 0x80
						}
					}
				}
			}
			if !bytes.Equal(loaded, f.LFDB()) || !last || ins[0] != 0xe6 || ins[len(ins)-1] != 0xe6 || limit >= 512 && len(scripts) != 1 {
				t.Fatal(limit, ins)
			}
		}
	}
	if _, err = LoadAndInstall(raw, InstallParams{}, 20); !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}
	if _, err = LoadAndInstall(nil, InstallParams{}, 512); err == nil {
		t.Fatal("bad CAP")
	}
}

func TestKeyPolicy(t *testing.T) {
	for _, n := range []int{16, 24, 32} {
		ks := testkit.Keys(t, 2, n)
		dek := testkit.Keys(t, 1, n)
		req := cmd.PutKeyRequest{CommandVersion: 1, Keys: ks, DEK: keyset.DEK{Version: 1, Key: dek.Keys[2]}}
		chained := req
		chained.AllowChaining = true
		if _, err := PutKeySetAdd(chained); !errors.Is(err, keyset.ErrInvalidKey) {
			t.Fatalf("chained PUT KEY: %v", err)
		}
		s, err := PutKeySetAdd(req)
		if err != nil {
			t.Fatal(err)
		}
		a := s.Commands[0].APDU
		if a.P1 != 0 || a.P2 != 0x81 || a.INS != 0xd8 || len(a.Data) != map[int]int{16: 71, 24: 119, 32: 119}[n] {
			t.Fatalf("%x", a.Data)
		}
		req.Replace = 1
		s, err = PutKeySetReplace(req)
		if err != nil || s.Commands[0].APDU.P1 != 1 {
			t.Fatal(err)
		}
		if _, err = PutKeySetAdd(req); err == nil {
			t.Fatal("replace as add")
		}
		if n > 16 {
			req.DEK.Key = testkit.Keys(t, 1, 16).Keys[2]
			if _, err = PutKeySetReplace(req); !errors.Is(err, keyset.ErrDEK) {
				t.Fatal(err)
			}
		}
	}
}

func TestManagement(t *testing.T) {
	for _, related := range []bool{false, true} {
		s, err := Delete(testkit.Package, related)
		if err != nil || (s.Commands[0].APDU.P2 == 0x80) != related {
			t.Fatal(s, err)
		}
	}
	if _, err := SetStatus(cmd.Applications, registry.Locked, testkit.Instance); err != nil {
		t.Fatal(err)
	}
	if _, err := GetStatus(cmd.StatusQuery{Scope: cmd.Modules}); err != nil {
		t.Fatal(err)
	}
	data := []cmd.DGI{{ID: 0x101, Data: bytes.Repeat([]byte{0xaa}, 450)}}
	ss, err := StoreData(data, 90)
	if err != nil || len(ss) < 2 {
		t.Fatal(err)
	}
	var full []byte
	for _, s := range ss {
		for _, c := range s.Commands {
			if c.Tag == script.CAPDU {
				full = append(full, c.APDU.Data...)
			}
		}
	}
	d, err := cmd.ParseDGIs(full)
	if err != nil || len(d) != 1 || !bytes.Equal(d[0].Data, data[0].Data) {
		t.Fatal(err)
	}
}

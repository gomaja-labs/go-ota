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
	"github.com/gomaja-labs/go-uicc/apdu"
)

func TestBlockLimit(t *testing.T) {
	for _, format := range []script.Format{script.Compact, script.Definite, script.Indefinite} {
		for _, load := range []bool{false, true} {
			for n := 1; n <= 255; n++ {
				a := apdu.Command{CLA: 0x80, INS: 0xe2, Data: make([]byte, n)}
				if load {
					a.INS, a.Le = 0xe8, 256
				}
				b := script.New(format)
				if format != script.Compact {
					b.Chain(script.More)
				}
				wire, err := b.APDU(a).Bytes()
				if err != nil {
					t.Fatal(err)
				}
				for _, short := range []int{0, 1} {
					budget := len(wire) - short
					if got := blockLimit(format, budget, load); got != n-short {
						t.Fatalf("format %v, load %t, budget %d: got %d, want %d", format, load, budget, got, n-short)
					}
				}
			}
		}
	}
}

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

func BenchmarkPackLoad(b *testing.B) {
	var commands []apdu.Command
	data := make([]byte, 255)
	for i := range 256 {
		block, err := cmd.Load(byte(i), i == 255, data)
		if err != nil {
			b.Fatal(err)
		}
		commands = append(commands, block)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := pack(script.Definite, commands, 32768); err != nil {
			b.Fatal(err)
		}
	}
}

func TestStoreDataExactBudget(t *testing.T) {
	for _, tc := range []struct{ budget, size int }{{13, 1}, {98, 86}} {
		values := []cmd.DGI{{ID: 0x101, Data: bytes.Repeat([]byte{0xaa}, tc.size)}}
		ss, err := StoreData(values, tc.budget)
		if err != nil || len(ss) != 1 || len(ss[0].Commands) != 1 {
			t.Errorf("budget %d: got %d scripts, %v", tc.budget, len(ss), err)
			continue
		}
		wire, err := ss[0].MarshalBinary()
		a := ss[0].Commands[0].APDU
		if err != nil || len(wire) != tc.budget || a.INS != 0xe2 || a.P1&0x80 == 0 || a.P2 != 0 {
			t.Errorf("budget %d: %x %v", tc.budget, wire, err)
		}
	}
}

func TestPackBERBoundaries(t *testing.T) {
	// Compare the sizing pass against real encoding on both sides of
	// each length transition, including the 0x83 form.
	for _, f := range []script.Format{script.Definite, script.Indefinite} {
		for _, size := range []int{110, 111, 112, 121, 122, 123, 237, 238, 239, 249, 250, 251, 65514, 65515, 65516, 65527, 65528, 65529} {
			a := apdu.Command{CLA: 0x80, INS: 0xe2, Data: make([]byte, size)}
			commands := []apdu.Command{a, {INS: 0xb0, Le: 1}, {INS: 0xb0, Le: 1}}
			pair := makeScript(f, script.First, commands[:2])
			wire, err := pair.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			for _, delta := range []int{-1, 0} {
				budget := len(wire) + delta
				ss, err := pack(f, commands, budget)
				if err != nil || len(ss) != 2 || len(ss[0].Commands) != 3+delta {
					t.Fatalf("format %d size %d budget %d: %d groups, %v", f, size, budget, len(ss), err)
				}
				for _, s := range ss {
					got, err := s.MarshalBinary()
					if err != nil || len(got) > budget {
						t.Fatalf("size %d: %d > %d, %v", size, len(got), budget, err)
					}
				}
			}
		}
	}
}

func TestStoreDataBERTransition(t *testing.T) {
	for _, tc := range []struct{ size, budget int }{
		{253, 275}, // 255+1 costs 276 bytes, 250+6 costs 275.
		{495, 520}, // Two 250-byte blocks.
		{500, 526}, // One 255-byte block and one 250-byte block.
	} {
		value := cmd.DGI{ID: 0x101, Data: bytes.Repeat([]byte{0xa5}, tc.size)}
		ss, err := StoreData([]cmd.DGI{value}, tc.budget)
		if err != nil || len(ss) != 1 || len(ss[0].Commands) != 2 {
			t.Fatalf("size %d: %d scripts, %v", tc.size, len(ss), err)
		}
		wire, err := ss[0].MarshalBinary()
		if err != nil || len(wire) != tc.budget {
			t.Fatalf("size %d: encoded %d bytes, %v", tc.size, len(wire), err)
		}
		var data []byte
		for i, c := range ss[0].Commands {
			a := c.APDU
			if c.Tag != script.CAPDU || a.INS != 0xe2 || a.P2 != byte(i) || (a.P1&0x80 != 0) != (i == 1) {
				t.Fatalf("block %d: %+v", i, c)
			}
			data = append(data, a.Data...)
		}
		want, err := value.MarshalBinary()
		if err != nil || !bytes.Equal(data, want) {
			t.Fatalf("reassembled data: %x, %v", data, err)
		}
		short, err := StoreData([]cmd.DGI{value}, tc.budget-1)
		if err != nil || len(short) != 2 {
			t.Fatalf("budget %d: %d scripts, %v", tc.budget-1, len(short), err)
		}
	}
}

func TestStoreDataSplitBoundaries(t *testing.T) {
	for _, tc := range []struct {
		sizes          []int
		budget, blocks int
	}{
		{[]int{750}, 784, 3},      // 255 + 250 + 250
		{[]int{246, 247}, 519, 2}, // 249 + 250, cut before the second header
		{[]int{246, 248}, 521, 2}, // 250 + 250 would split that header
		{[]int{11215}, 11584, 45}, // 44 x 250 + 220 beats 44 x 255
	} {
		var values []cmd.DGI
		var want []byte
		for i, size := range tc.sizes {
			v := cmd.DGI{ID: uint16(i + 1), Data: bytes.Repeat([]byte{byte(i + 1)}, size)}
			b, err := v.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			want = append(want, b...)
			values = append(values, v)
		}
		ss, err := StoreData(values, tc.budget)
		if err != nil || len(ss) != 1 || len(ss[0].Commands) != tc.blocks {
			t.Fatalf("sizes %v: %d scripts, %v", tc.sizes, len(ss), err)
		}
		var got []byte
		for _, c := range ss[0].Commands {
			got = append(got, c.APDU.Data...)
		}
		wire, err := ss[0].MarshalBinary()
		if err != nil || len(wire) != tc.budget || !bytes.Equal(got, want) {
			t.Fatalf("sizes %v: encoded %d bytes, %v", tc.sizes, len(wire), err)
		}
		if ss, err := StoreData(values, tc.budget-1); err != nil || len(ss) < 2 {
			t.Fatalf("sizes %v: %d scripts below budget, %v", tc.sizes, len(ss), err)
		}
	}
}

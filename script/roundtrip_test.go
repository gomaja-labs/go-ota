package script_test

import (
	"bytes"
	"testing"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-ota/ram"
	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/fs"
)

// TS 102 226 §§5, 7, 8.2.1.8. Build actual READ BINARY and STORE
// DATA scripts and compare the results visible in each response format.
func FuzzManagementScripts(f *testing.F) {
	for i := range 6 {
		f.Add(byte(i), bytes.Repeat([]byte{0x41}, i*64+1))
	}
	f.Fuzz(func(t *testing.T, mode byte, data []byte) {
		if len(data) == 0 || len(data) > 4096 {
			return
		}
		format := script.Format(mode % 3)
		var scripts []script.Script
		var err error
		if mode&1 == 0 {
			file := rfm.Transparent(fs.Path{fs.ADF, 0x6f75}, len(data))
			if format == script.Compact && len(data) > 255 {
				format = script.Definite
			}
			read, e := rfm.ReadEF(file)
			if e != nil {
				t.Fatal(e)
			}
			scripts = []script.Script{read}
		} else {
			scripts, err = ram.StoreData([]cmd.DGI{{ID: 0x101, Data: data}}, 128+int(mode))
			if err != nil {
				t.Fatal(err)
			}
			if len(scripts) > 1 && format == script.Compact {
				format = script.Indefinite
			}
		}
		off := 0
		for _, s := range scripts {
			s.Format = format
			b, err := s.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := script.Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			again, err := parsed.MarshalBinary()
			if err != nil || !bytes.Equal(b, again) {
				t.Fatal("command mismatch", err)
			}
			var responses []apdu.Response
			for _, obj := range parsed.Commands {
				if obj.Tag != script.CAPDU {
					continue
				}
				r := apdu.Response{SW: apdu.SWSuccess}
				if obj.APDU.Le > 0 {
					end := off + obj.APDU.Le
					if end > len(data) {
						t.Fatal("read length exceeds file")
					}
					r.Data = data[off:end]
					off = end
				}
				responses = append(responses, r)
			}
			r, err := script.Results(parsed, len(parsed.Commands), responses)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := r.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			got, err := script.ParseResponse(format, raw)
			if err != nil || r.Executed != got.Executed || len(r.APDUs) != len(got.APDUs) || got.Failure != nil {
				t.Fatal("response mismatch", err)
			}
			for i, a := range got.APDUs {
				if a.SW != apdu.SWSuccess || !bytes.Equal(a.Data, r.APDUs[i].Data) {
					t.Fatal("APDU mismatch", i)
				}
			}
		}
		if mode&1 == 0 && off != len(data) {
			t.Fatal("incomplete read", off, len(data))
		}
	})
}

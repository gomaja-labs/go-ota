package vcard_test

import (
	"testing"

	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/ctlv"
)

func TestErrorActions(t *testing.T) {
	d := profile(t)
	display := cat.Proactive{Details: cat.CommandDetails{Number: 1, Type: 0x21}, Destination: cat.Display, Objects: []ctlv.TLV{{Tag: cat.TagText, Value: []byte{4, 'O', 'K'}}}}
	tone := cat.Proactive{Details: cat.CommandDetails{Number: 2, Type: 0x20}, Destination: cat.Earpiece}
	d.Actions = map[byte]cat.Proactive{1: display, 2: tone}
	c := virtual(t, d)
	k := secret(t, d.Keys[0])
	bad := apdu.Command{INS: 0xff}
	for i, v := range []struct {
		b    *script.Builder
		want cat.CommandType
	}{
		{script.New(script.Definite).OnError([]byte{1}).APDU(bad), 0x21},
		{script.New(script.Definite).OnError([]byte{1}).OnError([]byte{2}).APDU(bad), 0x20},
		{script.New(script.Indefinite).OnError([]byte{2}).OnError(nil).APDU(bad), 0},
		{script.New(script.Indefinite).Proactive(script.ErrorAction, display).APDU(bad), 0x21},
		{script.New(script.Definite).APDU(bad).OnError([]byte{1}), 0},
		{script.New(script.Indefinite).Immediate([]byte{2}).APDU(bad), 0x20},
	} {
		h := header(fileTAR, uint64(i+1), 1)
		s := must(t)(v.b.Build())
		packet := seal(t, h, encode(t, s), k)
		report, actions := terminal(t, c, packet)
		por := open(t, report, h, k)
		if !por.Authenticated || por.Status != scp80.OK {
			t.Fatal(i, por)
		}
		result, err := script.ParseResponse(s.Format, por.Data)
		if err != nil || last(t, result).SW != apdu.SWInstruction {
			t.Fatal(i, result, err)
		}
		if v.want == 0 && len(actions) != 0 || v.want != 0 && (len(actions) != 1 || actions[0].Details.Type != v.want) {
			t.Fatal(i, actions)
		}
	}
}

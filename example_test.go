package ota_test

import (
	"bytes"
	"context"
	"fmt"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-ota/rfm"
	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/vcard"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/ef/usim"
	"github.com/gomaja-labs/go-uicc/fcp"
	"github.com/gomaja-labs/go-uicc/fs"
	"github.com/gomaja-labs/go-uicc/sim"
)

// Example updates a simulated USIM and recovers both EF images from
// the authenticated acknowledgement. All keys are synthetic.
func Example() {
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	files := sim.New()
	check(files.AddADF(aid.USIM, nil))
	check(files.AddFile(aid.USIM, fs.Path{fs.EFHPPLMN}, sim.File{
		Structure: fcp.Transparent, Data: []byte{6}, NoSFI: true,
	}))
	keys := keyset.KeySet{Version: 1}
	for id := byte(1); id <= 3; id++ {
		k, err := keyset.NewKey(id, keyset.AES, bytes.Repeat([]byte{id}, 16))
		check(err)
		keys.Keys = append(keys.Keys, k)
	}
	defer keys.Zero()
	const tar = aid.TARExpandedADF
	card, err := vcard.New(files, vcard.Domain{
		AID: aid.GPISD, Keys: []keyset.KeySet{keys}, RequireCipher: true,
		RFM: map[aid.TAR]vcard.RFMRoute{tar: {App: "\xf0\x00\x00\x00\x01", ADF: aid.USIM}},
	})
	check(err)

	file := rfm.Transparent(fs.Path{fs.ADF, fs.EFHPPLMN}, 1)
	change, err := rfm.SafeUpdateEF(file, usim.HPPLMN(7))
	check(err)
	wire, err := change.MarshalBinary()
	check(err)
	crypto, err := scp80.NewAES(keys.Keys[0].Bytes(), keys.Keys[1].Bytes())
	check(err)
	h := scp80.Header{SPI: scp80.SPI{0x16, 0x19}, KIc: 0x12, KID: 0x12, TAR: tar, CNTR: 1}
	packet, err := scp80.SealCommand(h, wire, crypto, scp80.SMSPP)
	check(err)

	// Download accepts a complete secured packet. This small result fits
	// in the acknowledgement. Larger results can arrive in delivery.Submit.
	delivery, err := card.Download(context.Background(), packet, "+12025550123")
	check(err)
	por, err := scp80.OpenResponse(delivery.Report, h, crypto, scp80.SMSPP)
	check(err)
	if !por.Authenticated || por.Status != scp80.OK {
		panic("missing authenticated success receipt")
	}
	evidence, err := rfm.ParseEvidence(file, por.Data)
	check(err)
	fmt.Printf("before %x, after %x, differences %d\n",
		evidence.Before.Raw, evidence.After.Raw, len(evidence.After.Drift(usim.HPPLMN(7))))
	// Output: before 06, after 07, differences 0
}

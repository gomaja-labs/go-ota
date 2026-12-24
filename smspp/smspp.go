// Package smspp binds SCP80 packets to binary short messages (3GPP TS
// 31.115 V19.0.0 §4) and SMS-PP DOWNLOAD (TS 31.111 V19.4.0 and
// V20.0.0 §7.1.1).
// Packet arguments and extraction results start at CPL or RPL, without UDH.
package smspp

import (
	"bytes"
	"errors"
	"time"

	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja/go-sms/encoding/tpdu"
)

const (
	CommandIE  byte = 0x70
	ResponseIE byte = 0x71
	MaxAck          = 128 // Includes the three UDH octets (TS 31.111 V19.4.0 §7.1.1.2).
)

var ErrSMS = errors.New("smspp: invalid SMS-PP data download or response")

type TPDU = tpdu.TPDU

// Options supplies the address in the respective direction. Choose a
// distinct Reference for each outstanding concatenated message per peer.
// MissingUDHI models UICC-originated SMS only (TS 31.115 §4.1).
type Options struct {
	Originator, Destination string
	Timestamp               time.Time
	Reference               uint16
	Ref16Bit                bool
	MR                      byte
	MissingUDHI             bool
}

type reference uint16

func (r reference) Count() int { return int(r) }

// Deliver uses PID 7F, class-2 binary DCS F6 and the first-segment CPI
// (TS 31.115 V19.0.0 §§4.2–3).
func Deliver(packet []byte, o Options) ([]TPDU, error) {
	p, err := tpdu.NewDeliver(tpdu.WithOA(tpdu.NewAddress(tpdu.FromNumber(o.Originator))))
	if err != nil {
		return nil, err
	}
	p.SCTS.Time = o.Timestamp
	p.SetPID(tpdu.PIDUSIMDataDownload)
	p.SetDCS(byte(tpdu.DcsUSIMDataDownload))
	return segment(*p, packet, o, CommandIE)
}

// Submit carries the complete PoR, including when a short status 0B has
// already been acknowledged (TS 31.115 V19.0.0 §§4.1, 4.4–5).
func Submit(packet []byte, o Options) ([]TPDU, error) {
	p, err := tpdu.NewSubmit(tpdu.WithDA(tpdu.NewAddress(tpdu.FromNumber(o.Destination))))
	if err != nil {
		return nil, err
	}
	p.SetDCS(byte(tpdu.Dcs8BitData))
	p.MR = o.MR
	return segment(*p, packet, o, ResponseIE)
}

func segment(p TPDU, packet []byte, o Options, id byte) ([]TPDU, error) {
	if len(packet) == 0 || len(packet) > 255*134-2 || !o.Ref16Bit && o.Reference > 255 {
		return nil, ErrSMS
	}
	p.SetUDH(tpdu.UserDataHeader{{ID: id}})
	opts := []tpdu.SegmentationOption{tpdu.WithConcatRef(reference(o.Reference))}
	if o.Ref16Bit {
		opts = append(opts, tpdu.With16BitConcatRef)
	}
	parts, err := p.Segment(bytes.Clone(packet), opts...)
	if err != nil {
		return nil, err
	}
	if id == ResponseIE && o.MissingUDHI {
		for i := range parts {
			if err = omit(&parts[i]); err != nil {
				return nil, err
			}
		}
	}
	// Segment bounds each binary TP-UD. Validate the shared address and
	// timestamp once on the segment with the largest UDH (TS 31.115 §§4.3, 4.5).
	if _, err = parts[0].MarshalBinary(); err != nil {
		return nil, err
	}
	return parts, nil
}

func omit(p *TPDU) error {
	h, err := p.UDH.MarshalBinary()
	if err != nil {
		return err
	}
	p.SetUD(append(h, p.UD...))
	p.SetUDH(nil)
	return nil
}

// DeliverReport creates an RP-ACK for a DELIVER with PID 7F and DCS F6.
// For other download encodings, set the original DCS on the result
// (TS 31.111 V19.4.0 §7.1.1.1). Negative models legacy RP-ERROR D5
// with data, distinct from toolkit busy D4 (TS 23.040 §9.2.3.22).
func DeliverReport(packet []byte, negative, missingUDHI bool) (TPDU, error) {
	if len(packet) < 1 || len(packet) > MaxAck-3 {
		return TPDU{}, ErrSMS
	}
	p, err := tpdu.NewDeliverReport()
	if err != nil {
		return TPDU{}, err
	}
	if negative {
		p.RPMessage = tpdu.RPError
		p.FCS = tpdu.FCSUSIMDataDownloadError
	}
	p.SetPID(tpdu.PIDUSIMDataDownload)
	p.SetDCS(byte(tpdu.DcsUSIMDataDownload))
	p.SetUDH(tpdu.UserDataHeader{{ID: ResponseIE}})
	p.SetUD(bytes.Clone(packet))
	if missingUDHI {
		if err = omit(p); err != nil {
			return TPDU{}, err
		}
	}
	return *p, nil
}

func ParseDeliver(raw []byte) (TPDU, error) { return parse(raw, tpdu.MT, tpdu.RPAck, tpdu.SmsDeliver) }
func ParseSubmit(raw []byte) (TPDU, error)  { return parse(raw, tpdu.MO, tpdu.RPAck, tpdu.SmsSubmit) }
func ParseReport(raw []byte, negative bool) (TPDU, error) {
	rp := tpdu.RPAck
	if negative {
		rp = tpdu.RPError
	}
	return parse(raw, tpdu.MO, rp, tpdu.SmsDeliverReport)
}
func parse(raw []byte, d tpdu.Direction, rp tpdu.RPMessage, want tpdu.SmsType) (TPDU, error) {
	p := TPDU{Direction: d, RPMessage: rp}
	if len(raw) == 0 || len(raw) > 232 {
		return TPDU{}, ErrSMS
	}
	if err := p.UnmarshalBinary(raw); err != nil {
		return TPDU{}, err
	}
	if p.SmsType() != want {
		return TPDU{}, ErrSMS
	}
	return p, nil
}

// EnvelopeSMSPP wraps a DELIVER TPDU with the service-centre address
// (TON/NPI and digits, no length octet) in an 80 C2 00 00 command.
func EnvelopeSMSPP(p TPDU, scAddr []byte) (apdu.Command, error) {
	if _, _, err := fragment(&p, CommandIE); err != nil {
		return apdu.Command{}, err
	}
	raw, err := p.MarshalBinary()
	if err != nil {
		return apdu.Command{}, err
	}
	e, err := cat.SMSPP(scAddr, raw)
	if err != nil {
		return apdu.Command{}, err
	}
	return e.Command()
}

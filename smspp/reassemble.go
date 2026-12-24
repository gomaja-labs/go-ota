package smspp

import (
	"bytes"

	"github.com/gomaja/go-sms/encoding/tpdu"
)

// ExtractCommand and ExtractPoRFromSubmit accept any segment order. Only
// the first segment carries the security IE. Retransmissions must be
// byte-identical to the TPDU already received for that sequence number.
func ExtractCommand(parts []TPDU) ([]byte, error)       { return assemble(parts, CommandIE) }
func ExtractPoRFromSubmit(parts []TPDU) ([]byte, error) { return assemble(parts, ResponseIE) }

// ExtractPoRFromDeliverReport accepts RP-ACK data (TS 31.111 V19.4.0
// §7.1.1.1) and tolerates legacy terminals returning data on RP-ERROR
// D5. Other causes, including toolkit busy D4, convey no PoR (3GPP
// TS 23.040 V20.1.0 §9.2.3.22).
func ExtractPoRFromDeliverReport(p TPDU) ([]byte, error) {
	if p.SmsType() != tpdu.SmsDeliverReport || p.RPMessage != tpdu.RPAck && p.RPMessage != tpdu.RPError || p.RPMessage == tpdu.RPError && p.FailureCause() != tpdu.FCSUSIMDataDownloadError || p.RPMessage == tpdu.RPAck && p.FCS != 0 {
		return nil, ErrSMS
	}
	info, d, err := fragment(&p, ResponseIE)
	if err != nil || info.Total != 1 || len(d) > MaxAck-3 {
		return nil, ErrSMS
	}
	return bytes.Clone(d), nil
}

func fragment(p *TPDU, id byte) (tpdu.ConcatInfo, []byte, error) {
	var zero tpdu.ConcatInfo
	switch id {
	case CommandIE:
		// TS 31.111 V19.4.0 §7.1.1.1, TS 23.040 V20.1.0 §§9.2.3.9–10
		// and TS 23.038 V20.0.0 §4 permit multiple class-2 binary encodings.
		if p.SmsType() != tpdu.SmsDeliver || !p.UDHI() || p.PID != tpdu.PIDUSIMDataDownload ||
			p.DCS.Alphabet() != tpdu.Alpha8Bit || p.DCS.Compressed() || p.DCS.Class() != tpdu.MClass2 {
			return zero, nil, ErrSMS
		}
	case ResponseIE:
		if p.SmsType() != tpdu.SmsSubmit && p.SmsType() != tpdu.SmsDeliverReport || p.DCS.Alphabet() != tpdu.Alpha8Bit || p.DCS.Compressed() {
			return zero, nil, ErrSMS
		}
	}
	h, d := p.UDH, p.UD
	if !p.UDHI() {
		if h != nil {
			return zero, nil, ErrSMS
		}
		var err error
		h, d, err = tpdu.ParseUserDataAssumingHeader(d)
		if err != nil {
			return zero, nil, err
		}
	}
	if len(h) < 1 || len(h) > 2 || len(d) < 1 || len(d) > 137 || 1+h.UDHL()+len(d) > 140 {
		return zero, nil, ErrSMS
	}
	info := tpdu.ConcatInfo{Total: 1, Seqno: 1}
	seen := false
	for _, ie := range h {
		switch ie.ID {
		case id:
			if seen || len(ie.Data) != 0 {
				return zero, nil, ErrSMS
			}
			seen = true
		case tpdu.IEIConcat8Bit, tpdu.IEIConcat16Bit:
			if info.Total != 1 {
				return zero, nil, ErrSMS
			}
			var err error
			info, err = ie.ConcatInfo()
			if err != nil || !info.Valid() || info.Total < 2 {
				return zero, nil, ErrSMS
			}
		default:
			return zero, nil, ErrSMS
		}
	}
	if seen != (info.Seqno == 1) {
		return zero, nil, ErrSMS
	}
	return info, d, nil
}

func assemble(parts []TPDU, id byte) ([]byte, error) {
	var c Collector
	for i := range parts {
		p := &parts[i]
		if id == ResponseIE && p.SmsType() != tpdu.SmsSubmit {
			return nil, ErrSMS
		}
		info, d, err := fragment(p, id)
		if err != nil {
			return nil, err
		}
		if err := c.insert(p, info, d); err != nil {
			return nil, err
		}
	}
	if c.received == 0 || c.received != c.info.Total {
		return nil, ErrSMS
	}
	return bytes.Join(c.parts, nil), nil
}

// Collector accepts a single in-flight command per bearer. Its zero value
// is ready for use. Serialize calls and reset it on transport timeout.
// The originator and reference identify a message across service centres
// (3GPP TS 23.040 V20.1.0 §§9.2.3.24.1, 9.2.3.24.8).
type Collector struct {
	parts, wire [][]byte
	info        tpdu.ConcatInfo
	address     tpdu.Address
	pid         byte
	dcs         tpdu.DCS
	received    int
}

func (c *Collector) Reset() { *c = Collector{} }

// Add ignores identical retransmissions. Conflicting segments return
// ErrSMS without displacing any previously accepted data.
func (c *Collector) Add(p TPDU) (packet []byte, complete bool, err error) {
	info, d, err := fragment(&p, CommandIE)
	if err != nil {
		return nil, false, err
	}
	if info.Total == 1 {
		return bytes.Clone(d), true, nil
	}
	if err := c.insert(&p, info, d); err != nil {
		return nil, false, err
	}
	if c.received != info.Total {
		return nil, false, nil
	}
	defer c.Reset()
	return bytes.Join(c.parts, nil), true, nil
}

func (c *Collector) insert(p *TPDU, info tpdu.ConcatInfo, data []byte) error {
	// TS 23.040 §§9.2.2.1–2. Only TP-OA in DELIVER or TP-DA in
	// SUBMIT is transmitted. The unused address can differ after parsing.
	address := p.OA
	if p.SmsType() == tpdu.SmsSubmit {
		address = p.DA
	}
	if c.parts != nil && (address != c.address || p.PID != c.pid || p.DCS != c.dcs ||
		info.Total != c.info.Total || info.Ref != c.info.Ref || info.Ref16Bit != c.info.Ref16Bit) {
		return ErrSMS
	}
	wire, err := p.MarshalBinary()
	if err != nil {
		return err
	}
	// Allocate by the validated segment count (at most 255), independent
	// of the number of transmissions.
	if c.parts == nil {
		c.address, c.pid, c.dcs = address, p.PID, p.DCS
		c.info = info
		slots := make([][]byte, 2*info.Total)
		c.parts, c.wire = slots[:info.Total:info.Total], slots[info.Total:]
	}
	i := info.Seqno - 1
	if c.wire[i] != nil {
		if !bytes.Equal(c.wire[i], wire) {
			return ErrSMS
		}
		return nil
	}
	// TP-UD ends both DELIVER and SUBMIT (TS 23.040 §§9.2.2.1–2).
	// For binary data the owned TPDU snapshot already contains the
	// exact payload after the UDH, even with an implicit response UDH.
	if !bytes.HasSuffix(wire, data) {
		return ErrSMS
	}
	c.wire[i], c.parts[i] = wire, wire[len(wire)-len(data):]
	c.received++
	return nil
}

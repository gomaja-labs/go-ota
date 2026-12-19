// Command ota seals, opens and dissects offline hexadecimal OTA traces.
// It never connects to a reader or network. Secret keys are read only
// from OTA_KIC_KEY and OTA_KID_KEY, as hexadecimal octets.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/gomaja-labs/go-ota/scp80"
	"github.com/gomaja-labs/go-ota/smspp"
)

const usage = `ota <operation> <kind> [flags] [hex ...]
  seal     command | por | deliver | submit | ack | error
  open     command | por
  dissect  command | por | deliver | submit | ack | error | envelope
           rfm | ram | rfm-response | ram-response | scp81 | push
Use one argument per TPDU or pipe hexadecimal input on stdin.
Use -h after a kind for flags. Keys are hex in OTA_KIC_KEY and OTA_KID_KEY.
For a PoR supply -sent with the original command, or its header flags.
`

var errUsage = errors.New("run ota -h for usage")

const maxTrace = 18 << 20

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "ota:", err)
		os.Exit(1)
	}
}

type options struct {
	binding                                   scp80.Binding
	spi, kic, kid, tar, counter, sent, status string
	cc                                        int
	legacy, raw                               bool
	format, address                           string
	reference                                 uint
	wide, missing, v12, sgp, legacyMedia      bool
}

func (o *options) flags(f *flag.FlagSet, op, kind string) {
	if kind == "command" || kind == "por" {
		f.Func("binding", "smspp (default) or generic", func(s string) error {
			switch s {
			case "smspp":
				o.binding = scp80.SMSPP
			case "generic":
				o.binding = scp80.Generic
			default:
				return errUsage
			}
			return nil
		})
		if op != "dissect" {
			f.IntVar(&o.cc, "cc", 8, "provisioned MAC size in bytes")
			f.BoolVar(&o.legacy, "legacy", false, "explicitly enable legacy triple DES")
			if op == "seal" || kind == "por" {
				f.StringVar(&o.spi, "spi", "1619", "SPI in hex")
				f.StringVar(&o.kic, "kic", "12", "KIc identifier in hex")
				f.StringVar(&o.kid, "kid", "12", "KID identifier in hex")
				f.StringVar(&o.tar, "tar", "", "TAR in hex")
				f.StringVar(&o.counter, "cntr", "", "5-byte counter in hex")
			}
			if kind == "por" {
				f.StringVar(&o.sent, "sent", "", "original command packet in hex")
				if op == "seal" {
					f.StringVar(&o.status, "status", "00", "response status in hex")
				}
			}
		}
	}
	if op == "open" || op == "dissect" && bearer(kind) {
		f.BoolVar(&o.raw, "raw", false, "print only verified data or extracted packet in hex")
	}
	if op == "seal" && bearer(kind) {
		if kind == "deliver" || kind == "submit" {
			f.StringVar(&o.address, "address", "", "originator for DELIVER or destination for SUBMIT")
			f.UintVar(&o.reference, "ref", 1, "concatenation reference")
			f.BoolVar(&o.wide, "ref16", false, "16-bit concatenation reference")
		}
		if kind != "deliver" {
			f.BoolVar(&o.missing, "missing-udhi", false, "omit TP-UDHI")
		}
	}
	if strings.HasSuffix(kind, "-response") {
		f.StringVar(&o.format, "format", "definite", "compact, definite or indefinite")
	}
	if kind == "push" {
		f.BoolVar(&o.v12, "v12", false, "accept Amendment B v1.2 DNS")
	}
	if kind == "scp81" {
		f.BoolVar(&o.sgp, "sgp02", false, "require the SGP.02 ISD-R profile")
		f.BoolVar(&o.legacyMedia, "legacy-rfm", false, "use vendor command-data-response media type")
	}
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, err := io.WriteString(out, usage)
		return err
	}
	if len(args) < 2 {
		return errUsage
	}
	op, kind := args[0], args[1]
	if kind == "scp80" {
		kind = "command"
	}
	if kind == "smspp" {
		kind = "deliver"
	}
	o := options{binding: scp80.SMSPP}
	f := flag.NewFlagSet("ota "+op+" "+kind, flag.ContinueOnError)
	f.SetOutput(out)
	o.flags(f, op, kind)
	if err := f.Parse(args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	traces := f.Args()
	multipart := op == "dissect" && (kind == "deliver" || kind == "submit")
	if len(traces) == 0 || len(traces) == 1 && traces[0] == "-" {
		b, err := io.ReadAll(io.LimitReader(in, 3*maxTrace+1))
		if err != nil {
			return err
		}
		if len(b) > 3*maxTrace {
			return errors.New("trace too large")
		}
		traces = []string{string(b)}
		if multipart {
			traces = strings.Split(strings.TrimSpace(string(b)), "\n")
		}
	}
	if len(traces) > 255 || !multipart && len(traces) != 1 {
		return errUsage
	}
	var packets [][]byte
	for _, s := range traces {
		b, err := decode(s)
		if err != nil {
			return err
		}
		packets = append(packets, b)
	}
	if len(packets) == 0 {
		return errUsage
	}
	b := packets[0]
	if op == "dissect" {
		return o.dissect(out, kind, packets)
	}
	if op == "seal" && bearer(kind) {
		return o.wrap(out, kind, b)
	}
	if (op != "seal" && op != "open") || (kind != "command" && kind != "por") {
		return errUsage
	}
	return o.packet(out, op, kind, b)
}

func decode(s string) ([]byte, error) {
	compact := strings.Join(strings.Fields(s), "")
	if len(compact) > maxTrace*2 {
		return nil, errors.New("trace too large")
	}
	return hex.DecodeString(compact)
}

func number(s string, n int) (uint64, error) {
	if len(s) > n*2 {
		return 0, errUsage
	}
	return strconv.ParseUint(s, 16, n*8)
}

func (o options) header(k scp80.Crypter) (scp80.Header, error) {
	if o.sent != "" {
		if o.tar != "" || o.counter != "" {
			return scp80.Header{}, errUsage
		}
		b, err := decode(o.sent)
		if err != nil {
			return scp80.Header{}, err
		}
		sent, err := scp80.OpenCommand(b, k, o.binding, o.cc)
		return sent.Header, err
	}
	values := []string{o.spi, o.kic, o.kid, o.tar, o.counter}
	var nums [5]uint64
	for i, n := range []int{2, 1, 1, 3, 5} {
		v, err := number(values[i], n)
		if err != nil {
			return scp80.Header{}, errors.New("supply valid hex -spi -kic -kid -tar and -cntr values")
		}
		nums[i] = v
	}
	return scp80.Header{SPI: scp80.SPI{byte(nums[0] >> 8), byte(nums[0])}, KIc: byte(nums[1]), KID: byte(nums[2]), TAR: scp80.TAR(nums[3]), CNTR: nums[4], CCLength: o.cc}, nil
}

func (o options) keys() (scp80.Crypter, error) {
	enc, e1 := hex.DecodeString(os.Getenv("OTA_KIC_KEY"))
	defer clear(enc)
	mac, e2 := hex.DecodeString(os.Getenv("OTA_KID_KEY"))
	defer clear(mac)
	if e1 != nil || e2 != nil {
		return nil, errors.New("invalid hex in key environment")
	}
	if len(enc)+len(mac) == 0 {
		return nil, nil
	}
	if o.legacy {
		return scp80.NewTripleDES(scp80.LegacyOptIn, enc, mac)
	}
	return scp80.NewAES(enc, mac)
}

func (o options) packet(out io.Writer, op, kind string, b []byte) error {
	k, err := o.keys()
	if err != nil {
		return err
	}
	if op == "open" && kind == "command" {
		r, err := scp80.OpenCommand(b, k, o.binding, o.cc)
		if err != nil {
			return err
		}
		return o.opened(out, r.TAR, r.CNTR, r.PCNTR, r.Authenticated, r.Data, map[string]any{"spi": fmt.Sprintf("%02X%02X", r.SPI[0], r.SPI[1]), "kic": fmt.Sprintf("%02X", r.KIc), "kid": fmt.Sprintf("%02X", r.KID)})
	}
	h, err := o.header(k)
	if err != nil {
		return err
	}
	if op == "open" {
		r, err := scp80.OpenResponse(b, h, k, o.binding)
		if err != nil {
			return err
		}
		if o.raw && r.Status != scp80.OK {
			return fmt.Errorf("PoR status %02X", r.Status)
		}
		return o.opened(out, r.TAR, r.CNTR, r.PCNTR, r.Authenticated, r.Data, map[string]any{"status": fmt.Sprintf("%02X", r.Status)})
	}
	var packet []byte
	if kind == "command" {
		packet, err = scp80.SealCommand(h, b, k, o.binding)
	} else {
		code, e := number(o.status, 1)
		if e != nil {
			return e
		}
		packet, err = scp80.SealResponse(h, scp80.Status(code), b, k, o.binding)
	}
	if err != nil {
		return err
	}
	return writeHex(out, packet)
}

func (o options) opened(out io.Writer, tar scp80.TAR, counter uint64, pad byte, auth bool, data []byte, m map[string]any) error {
	if o.raw {
		if !auth {
			return errors.New("raw output requires authenticated data")
		}
		return writeHex(out, data)
	}
	m["authenticated"], m["data"], m["tar"], m["cntr"], m["pcntr"] = auth, hex.EncodeToString(data), fmt.Sprintf("%06X", tar), fmt.Sprintf("%010X", counter), pad
	return json.NewEncoder(out).Encode(m)
}

func writeHex(out io.Writer, b []byte) error { _, err := fmt.Fprintf(out, "%x\n", b); return err }

func bearer(s string) bool { return s == "deliver" || s == "submit" || s == "ack" || s == "error" }

func (o options) wrap(out io.Writer, kind string, b []byte) error {
	if o.reference > 65535 || (kind == "deliver" || kind == "submit") && o.address == "" {
		return errUsage
	}
	opts := smspp.Options{Originator: o.address, Destination: o.address, Reference: uint16(o.reference), Ref16Bit: o.wide, MissingUDHI: o.missing}
	var parts []smspp.TPDU
	var err error
	switch kind {
	case "deliver":
		parts, err = smspp.Deliver(b, opts)
	case "submit":
		parts, err = smspp.Submit(b, opts)
	default:
		var report smspp.TPDU
		report, err = smspp.DeliverReport(b, kind == "error", o.missing)
		parts = []smspp.TPDU{report}
	}
	if err != nil {
		return err
	}
	for _, part := range parts {
		wire, err := part.MarshalBinary()
		if err != nil {
			return err
		}
		if err = writeHex(out, wire); err != nil {
			return err
		}
	}
	return nil
}

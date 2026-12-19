package script

import (
	"bytes"

	"github.com/gomaja-labs/go-ota/internal/tlv"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
)

// Builder retains its first construction error. Build validates ordering,
// encodes and decodes once to return an independent wire-level script.
type Builder struct {
	s   Script
	err error
}

func New(f Format) *Builder { return &Builder{s: Script{Format: f}} }
func (b *Builder) add(c Command) *Builder {
	if b.err == nil {
		b.s.Commands = append(b.s.Commands, c)
	}
	return b
}
func (b *Builder) APDU(a apdu.Command) *Builder {
	a.Data = bytes.Clone(a.Data)
	return b.add(Command{Tag: CAPDU, APDU: a})
}
func (b *Builder) Chain(value byte) *Builder {
	return b.add(Command{Tag: Chaining, Value: []byte{value}})
}
func (b *Builder) Immediate(value []byte) *Builder {
	return b.add(Command{Tag: ImmediateAction, Value: bytes.Clone(value)})
}
func (b *Builder) OnError(value []byte) *Builder {
	return b.add(Command{Tag: ErrorAction, Value: bytes.Clone(value)})
}
func (b *Builder) ProactiveSessionIndication() *Builder {
	return b.Immediate([]byte{ProactiveSessionIndication})
}
func (b *Builder) EarlyResponse() *Builder { return b.Immediate([]byte{EarlyResponse}) }
func (b *Builder) Refresh(opts cat.RefreshOptions) *Builder {
	if b.err != nil {
		return b
	}
	p, err := cat.Refresh(1, opts)
	if err != nil {
		b.err = err
		return b
	}
	return b.Proactive(ImmediateAction, p)
}
func (b *Builder) Proactive(tag byte, p cat.Proactive) *Builder {
	if b.err != nil {
		return b
	}
	if tag != ImmediateAction && tag != ErrorAction {
		b.err = ErrScript
		return b
	}
	raw, err := p.MarshalBinary()
	if err != nil {
		b.err = err
		return b
	}
	_, val, _, ok := tlv.Take(raw)
	if !ok {
		b.err = ErrScript
		return b
	}
	return b.add(Command{Tag: tag, Value: val})
}
func (b *Builder) Bytes() ([]byte, error) {
	if b.err != nil {
		return nil, b.err
	}
	return b.s.MarshalBinary()
}
func (b *Builder) Build() (Script, error) {
	raw, err := b.Bytes()
	if err != nil {
		return Script{}, err
	}
	return Parse(raw)
}

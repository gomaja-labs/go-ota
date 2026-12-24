package rfm

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/ef"
	"github.com/gomaja-labs/go-uicc/ef/usim"
)

// State preserves the exact image alongside the typed semantic value.
type State struct {
	File  File
	Raw   []byte
	Value ef.File
}

func (s State) Drift(expected ef.File) []ef.Difference { return ef.Diff(expected, s.Value) }

// Batch retains the expected read sizes and order for response correlation.
type Batch struct {
	Script script.Script
	files  []File
}

func AuditReadBatch(files ...File) (Batch, error) {
	b := script.New(script.Definite)
	saved := slices.Clone(files)
	for i, f := range saved {
		_, n, err := f.geometry()
		if err != nil {
			return Batch{}, err
		}
		saved[i].Path = slices.Clone(f.Path)
		if err = f.selectFile(b); err != nil {
			return Batch{}, err
		}
		if err = f.transfer(b, n, nil); err != nil {
			return Batch{}, err
		}
	}
	s, err := b.Build()
	if err != nil {
		return Batch{}, err
	}
	return Batch{Script: s, files: saved}, nil
}

// Parse accepts the application bytes from an already verified response.
func (a Batch) Parse(raw []byte) ([]State, error) {
	return parse(a.Script, a.files, raw)
}

type Evidence struct{ Before, After State }

// ParseEvidence verifies both full reads through EarlyResponse. Definite
// replies carry an execution count. In an indefinite SCP81 reply every
// selection and update must also have an explicit successful R-APDU
// (TS 102 226 V19.0.0 §5.2.2 tables 5.10 and 5.10a).
func ParseEvidence(f File, raw []byte) (Evidence, error) {
	_, n, err := f.geometry()
	if err != nil {
		return Evidence{}, err
	}
	format := script.Definite
	if len(raw) > 0 && raw[0] == 0xaf {
		format = script.Indefinite
	}
	b := script.New(format)
	if err = f.selectFile(b); err != nil {
		return Evidence{}, err
	}
	for _, data := range [][]byte{nil, make([]byte, n), nil} {
		if err = f.transfer(b, n, data); err != nil {
			return Evidence{}, err
		}
	}
	s, err := b.EarlyResponse().Build()
	if err != nil {
		return Evidence{}, err
	}
	values, err := parse(s, []File{f, f}, raw)
	if err != nil {
		return Evidence{}, err
	}
	return Evidence{Before: values[0], After: values[1]}, nil
}

// Rollback creates an explicit restore from the original octets, including
// unused slots. Verify current state before sending it.
func (e Evidence) Rollback() (script.Script, error) {
	f := e.Before.File
	_, n, err := f.geometry()
	if err != nil || len(e.Before.Raw) != n {
		return script.Script{}, ErrFile
	}
	b := script.New(script.Definite)
	if err = f.selectFile(b); err != nil {
		return script.Script{}, err
	}
	if err = f.transfer(b, n, e.Before.Raw); err != nil {
		return script.Script{}, err
	}
	return b.Build()
}

func parse(s script.Script, files []File, raw []byte) ([]State, error) {
	r, err := script.ParseResponse(s.Format, raw)
	if err != nil || r.Failure != nil || s.Format == script.Definite && r.Executed != len(s.Commands) {
		return nil, ErrResponse
	}
	var images [][]byte
	var image []byte
	j := 0
	for _, c := range s.Commands {
		if c.Tag != script.CAPDU || s.Format == script.Definite && c.APDU.Le == 0 {
			continue
		}
		if j >= len(r.APDUs) || len(images) >= len(files) {
			return nil, ErrResponse
		}
		a := r.APDUs[j]
		j++
		if !a.SW.Success() {
			return nil, fmt.Errorf("%w: %w", ErrResponse, &apdu.StatusError{SW: a.SW})
		}
		if len(a.Data) != c.APDU.Le {
			return nil, ErrResponse
		}
		if c.APDU.Le == 0 {
			continue
		}
		image = append(image, a.Data...)
		_, n, err := files[len(images)].geometry()
		if err != nil || len(image) > n {
			return nil, ErrResponse
		}
		if len(image) == n {
			images = append(images, image)
			image = nil
		}
	}
	if j != len(r.APDUs) || len(images) != len(files) || len(image) != 0 {
		return nil, ErrResponse
	}
	states := make([]State, len(files))
	for i, f := range files {
		decode := f.Decode
		if decode == nil {
			decode = usim.Decode
		}
		value, err := decode(f.Path[len(f.Path)-1], bytes.Clone(images[i]))
		if err != nil {
			return nil, err
		}
		// Each result owns its selection path. Batch.Parse may run again
		// while a caller is preparing a rollback from earlier evidence.
		f.Path = slices.Clone(f.Path)
		states[i] = State{File: f, Raw: images[i], Value: value}
	}
	return states, nil
}

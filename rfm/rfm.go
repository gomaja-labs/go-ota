// Package rfm compiles typed Remote File Management scripts for the
// application selected by the TAR or HTTP target. See ETSI TS 102 226
// V19.0.0 §§5.2, 7 and 3GPP TS 31.116 V19.0.0 §5.
package rfm

import (
	"errors"
	"slices"

	"github.com/gomaja-labs/go-ota/script"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/cat"
	"github.com/gomaja-labs/go-uicc/ef"
	"github.com/gomaja-labs/go-uicc/ef/usim"
	"github.com/gomaja-labs/go-uicc/fcp"
	"github.com/gomaja-labs/go-uicc/fs"
)

var (
	ErrFile     = errors.New("rfm: invalid file path, geometry or record")
	ErrResponse = errors.New("rfm: incomplete or inconsistent script response")
)

// File identifies a transparent EF or a one-based linear fixed record.
// Decode defaults to usim.Decode. Pass uicc.Decode, isim.Decode or
// telecom.Decode for files in other application namespaces.
type File struct {
	Path   fs.Path
	FCP    fcp.Template
	Record byte
	Decode func(fs.FID, []byte) (ef.File, error)
}

func Transparent(path fs.Path, size int) File {
	f := File{Path: slices.Clone(path)}
	f.FCP.Structure = fcp.Transparent
	f.FCP.FileSize = size
	if len(path) > 0 {
		f.FCP.FID = path[len(path)-1]
	}
	return f
}

func (f File) geometry() (fcp.Template, int, error) {
	if !f.Path.Valid() {
		return fcp.Template{}, 0, ErrFile
	}
	id := f.Path[len(f.Path)-1]
	t := f.FCP
	if id == fs.MF || id == fs.ADF || t.FID != 0 && t.FID != id {
		return t, 0, ErrFile
	}
	t.FID = id
	n, err := t.ContentSize()
	if err != nil || n < 1 || n > 32768 {
		return t, 0, ErrFile
	}
	if t.IsRecord() {
		if t.Structure != fcp.LinearFixed || f.Record == 0 || int(f.Record) > t.RecordCount {
			return t, 0, ErrFile
		}
	} else if f.Record != 0 {
		return t, 0, ErrFile
	}
	return t, n, nil
}

func (f File) selectFile(b *script.Builder) error {
	var c apdu.Command
	var err error
	if len(f.Path) == 1 {
		c, err = apdu.SelectFile(f.Path[0])
	} else {
		c, err = apdu.SelectPath(f.Path)
	}
	if err != nil {
		return err
	}
	// Selection by DF name is forbidden (§7.1). Suppress FCP so the
	// definite response contains only data reads and the last status.
	c.P2, c.Le = 0x0c, 0
	b.APDU(c)
	return nil
}

// Limit chunks to 255. In remote READ BINARY a zero short Le means
// "all remaining bytes", even when more than 256 are available (§7.1).
func (f File) transfer(b *script.Builder, n int, data []byte) error {
	for off := 0; off < n; {
		size := min(n-off, 255)
		var c apdu.Command
		var err error
		switch {
		case f.Record != 0:
			size = n
			if data == nil {
				c, err = apdu.ReadRecord(f.Record, n)
			} else {
				c, err = apdu.UpdateRecord(f.Record, data)
			}
		case data == nil:
			c, err = apdu.ReadBinary(off, size)
		default:
			c, err = apdu.UpdateBinary(off, data[off:off+size])
		}
		if err != nil {
			return err
		}
		b.APDU(c)
		off += size
	}
	return nil
}

func ReadEF(f File) (script.Script, error) {
	batch, err := AuditReadBatch(f)
	return batch.Script, err
}

// UpdateEF sizes the encoded file using ef.MarshalFor. Padding follows
// the codec's slot alignment and fill rules. Oversized values fail.
func UpdateEF(f File, v ef.File) (script.Script, error) {
	b := script.New(script.Definite)
	if err := write(b, f, v, false); err != nil {
		return script.Script{}, err
	}
	return b.Build()
}

func write(b *script.Builder, f File, v ef.File, readBack bool) error {
	t, n, err := f.geometry()
	if err != nil {
		return err
	}
	data, err := ef.MarshalFor(v, t)
	if err != nil {
		return err
	}
	if err = f.selectFile(b); err != nil {
		return err
	}
	if readBack {
		if err = f.transfer(b, n, nil); err != nil {
			return err
		}
	}
	if err = f.transfer(b, n, data); err != nil {
		return err
	}
	if readBack {
		return f.transfer(b, n, nil)
	}
	return nil
}

func fullPath(p fs.Path) fs.Path {
	if p[0] == fs.MF {
		return p
	}
	return append(fs.Path{fs.MF}, p...)
}

// SafeUpdateEF reads the previous contents, writes the full EF, reads it
// back, then requests early response before REFRESH (§5.2.1.2). This
// provides recovery evidence, not an atomic transaction. Default REFRESH
// is file change notification for the supplied path.
func SafeUpdateEF(f File, v ef.File, refresh ...cat.RefreshOptions) (script.Script, error) {
	if len(refresh) > 1 {
		return script.Script{}, ErrFile
	}
	b := script.New(script.Definite)
	if err := write(b, f, v, true); err != nil {
		return script.Script{}, err
	}
	opts := cat.RefreshOptions{Mode: cat.FileChangeNotification, Files: []fs.Path{fullPath(f.Path)}}
	if len(refresh) > 0 {
		opts = refresh[0]
	}
	return b.EarlyResponse().Refresh(opts).Build()
}

// SteeringOptions selects file change notification instead of steering
// and sets the optional forbidden list capacity (default 12 octets).
type SteeringOptions struct {
	FCN       bool
	FPLMNSize int
}

// SteeringOfRoamingUpdate compiles an ADF-scoped USIM update. Set the
// selector and NASConfig Size fields to the provisioned capacities.
// TS 31.102 V19.6.0 and V20.1.0 §§4.2.6, 4.2.16, 4.2.53, 4.2.94
// define the files. See TS 31.111 V19.4.0 and V20.0.0 and ETSI TS
// 102 223 V19.0.0 §§6.6.13, 8.6 for REFRESH qualifiers 07 and 01.
func SteeringOfRoamingUpdate(oplmn usim.Selector, hpplmn usim.HPPLMN, nasconfig usim.NASConfig, fplmnClear bool, options ...SteeringOptions) (script.Script, error) {
	if oplmn.ID != fs.EFOPLMNwAcT || len(options) > 1 {
		return script.Script{}, ErrFile
	}
	var o SteeringOptions
	if len(options) > 0 {
		o = options[0]
	}
	values := []ef.File{oplmn, hpplmn, nasconfig}
	if fplmnClear {
		if o.FPLMNSize == 0 {
			o.FPLMNSize = 12
		}
		if o.FPLMNSize < 12 || o.FPLMNSize > 32768 || o.FPLMNSize%3 != 0 {
			return script.Script{}, ErrFile
		}
		values = append(values, usim.PLMNList{ID: fs.EFFPLMN, Size: o.FPLMNSize})
	}
	b := script.New(script.Definite)
	var files []fs.Path
	for _, v := range values {
		raw, err := v.MarshalBinary()
		if err != nil {
			return script.Script{}, err
		}
		p := fs.Path{fs.ADF, v.Format().FID}
		if err = write(b, Transparent(p, len(raw)), v, false); err != nil {
			return script.Script{}, err
		}
		files = append(files, fullPath(p))
	}
	opts := cat.RefreshOptions{Mode: cat.SteeringOfRoaming, Networks: oplmn.Entries}
	if o.FCN {
		opts = cat.RefreshOptions{Mode: cat.FileChangeNotification, Files: files}
	}
	return b.EarlyResponse().Refresh(opts).Build()
}

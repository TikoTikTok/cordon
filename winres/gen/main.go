// Command gen writes the Windows resources of cordon.exe: the app icon (from
// winres/icon-*.png) and the version information (from core.Version). It
// writes rsrc_windows_amd64.syso, which the Go linker adds to the executable,
// and winres/cordon.ico. Run it from the repository root with `go generate`.
//
// It uses only the standard library, so building Cordon pulls in no resource
// tool, and its output is byte-for-byte reproducible: CI regenerates it and
// fails if the committed .syso differs.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16

	// IconID is the RT_GROUP_ICON id; main.go passes it to the window.
	iconID = 1
	langUS = 0x0409
)

type resource struct {
	typ, id uint32
	data    []byte
}

type icon struct {
	size int
	png  []byte
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "winres:", err)
		os.Exit(1)
	}
}

func run() error {
	icons, err := loadIcons("winres")
	if err != nil {
		return err
	}
	version, err := readVersion("internal/core/manager.go")
	if err != nil {
		return err
	}

	var res []resource
	group := new(bytes.Buffer)
	le(group, uint16(0), uint16(1), uint16(len(icons))) // GRPICONDIR
	for i, ic := range icons {
		id := uint32(i + 1)
		res = append(res, resource{rtIcon, id, ic.png})
		le(group, dim(ic.size), dim(ic.size), uint8(0), uint8(0), uint16(1), uint16(32), uint32(len(ic.png)), uint16(id))
	}
	res = append(res, resource{rtGroupIcon, iconID, group.Bytes()})
	res = append(res, resource{rtVersion, 1, versionInfo(version)})

	if err := os.WriteFile("rsrc_windows_amd64.syso", coff(res), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join("winres", "cordon.ico"), ico(icons), 0o644)
}

// loadIcons reads winres/icon-<size>.png, smallest first.
func loadIcons(dir string) ([]icon, error) {
	names, err := filepath.Glob(filepath.Join(dir, "icon-*.png"))
	if err != nil || len(names) == 0 {
		return nil, fmt.Errorf("no icon PNGs in %s (run winres/make-icons.ps1)", dir)
	}
	var icons []icon
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if cfg.Width != cfg.Height || cfg.Width > 256 {
			return nil, fmt.Errorf("%s: %dx%d, want a square of at most 256", n, cfg.Width, cfg.Height)
		}
		icons = append(icons, icon{cfg.Width, b})
	}
	sort.Slice(icons, func(i, j int) bool { return icons[i].size < icons[j].size })
	return icons, nil
}

// dim is an icon dimension as ICO stores it: 256 is written as 0.
func dim(n int) uint8 { return uint8(n & 0xff) }

func readVersion(path string) ([4]uint16, error) {
	var v [4]uint16
	b, err := os.ReadFile(path)
	if err != nil {
		return v, err
	}
	m := regexp.MustCompile(`(?m)^const Version = "(\d+)\.(\d+)\.(\d+)"`).FindSubmatch(b)
	if m == nil {
		return v, fmt.Errorf("no `const Version = \"x.y.z\"` in %s", path)
	}
	for i := 0; i < 3; i++ {
		n, err := strconv.ParseUint(string(m[i+1]), 10, 16)
		if err != nil {
			return v, err
		}
		v[i] = uint16(n)
	}
	return v, nil
}

// ico is the same icons as a standalone .ico file.
func ico(icons []icon) []byte {
	b := new(bytes.Buffer)
	le(b, uint16(0), uint16(1), uint16(len(icons)))
	off := 6 + 16*len(icons)
	for _, ic := range icons {
		le(b, dim(ic.size), dim(ic.size), uint8(0), uint8(0), uint16(1), uint16(32), uint32(len(ic.png)), uint32(off))
		off += len(ic.png)
	}
	for _, ic := range icons {
		b.Write(ic.png)
	}
	return b.Bytes()
}

// versionInfo builds a VS_VERSIONINFO block.
func versionInfo(v [4]uint16) []byte {
	ver := fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
	fixed := new(bytes.Buffer)
	le(fixed,
		uint32(0xFEEF04BD), uint32(0x00010000), // signature, struct version
		uint32(v[0])<<16|uint32(v[1]), uint32(v[2])<<16|uint32(v[3]), // file version
		uint32(v[0])<<16|uint32(v[1]), uint32(v[2])<<16|uint32(v[3]), // product version
		uint32(0x3F), uint32(0), // flags mask, flags
		uint32(0x00040004), uint32(1), uint32(0), // VOS_NT_WINDOWS32, VFT_APP, subtype
		uint32(0), uint32(0), // date
	)
	strs := [][2]string{
		{"CompanyName", "TikoTikTok"},
		{"FileDescription", "Cordon"},
		{"FileVersion", ver},
		{"InternalName", "cordon"},
		{"LegalCopyright", "Copyright (c) 2026 TikoTikTok. MIT License."},
		{"OriginalFilename", "cordon.exe"},
		{"ProductName", "Cordon"},
		{"ProductVersion", ver},
		{"Comments", "Isolated-by-default virtual networks for Windows. https://github.com/TikoTikTok/cordon"},
	}
	var table [][]byte
	for _, kv := range strs {
		val := utf16z(kv[1])
		table = append(table, node(kv[0], 1, uint16(len(val)/2), val))
	}
	translation := new(bytes.Buffer)
	le(translation, uint16(langUS), uint16(1200)) // US English, Unicode
	return node("VS_VERSION_INFO", 0, uint16(fixed.Len()), fixed.Bytes(),
		node("StringFileInfo", 1, 0, nil, node("040904B0", 1, 0, nil, table...)),
		node("VarFileInfo", 1, 0, nil, node("Translation", 0, uint16(translation.Len()), translation.Bytes())),
	)
}

// node is one version-info block: header, key, value and children, each
// aligned to 4 bytes. valueLen is in the unit the block type uses.
func node(key string, typ, valueLen uint16, value []byte, children ...[]byte) []byte {
	b := new(bytes.Buffer)
	le(b, uint16(0), valueLen, typ)
	b.Write(utf16z(key))
	pad4(b)
	b.Write(value)
	for _, c := range children {
		pad4(b)
		b.Write(c)
	}
	out := b.Bytes()
	binary.LittleEndian.PutUint16(out, uint16(len(out)))
	return out
}

// coff lays the resources out as a .rsrc section in an amd64 COFF object.
// Each data entry's address is a relocation against the section, which the
// Go linker resolves when it places the section in the executable.
func coff(res []resource) []byte {
	sort.Slice(res, func(i, j int) bool {
		if res[i].typ != res[j].typ {
			return res[i].typ < res[j].typ
		}
		return res[i].id < res[j].id
	})
	var types []uint32
	byType := map[uint32][]resource{}
	for _, r := range res {
		if len(byType[r.typ]) == 0 {
			types = append(types, r.typ)
		}
		byType[r.typ] = append(byType[r.typ], r)
	}

	// Sizes of the three directory levels, then the data entries, then the data.
	dirSize := func(n int) int { return 16 + 8*n }
	off := dirSize(len(types))
	typeDir := map[uint32]int{}
	for _, t := range types {
		typeDir[t] = off
		off += dirSize(len(byType[t]))
	}
	langDir := make([]int, len(res))
	for i := range res {
		langDir[i] = off
		off += dirSize(1)
	}
	entry := make([]int, len(res))
	for i := range res {
		entry[i] = off
		off += 16
	}
	data := make([]int, len(res))
	for i, r := range res {
		off = (off + 7) &^ 7
		data[i] = off
		off += len(r.data)
	}

	sec := make([]byte, off)
	dir := func(at, n int) int {
		binary.LittleEndian.PutUint16(sec[at+14:], uint16(n)) // id entries
		return at + 16
	}
	put := func(at int, id uint32, target int, subdir bool) {
		binary.LittleEndian.PutUint32(sec[at:], id)
		t := uint32(target)
		if subdir {
			t |= 0x80000000
		}
		binary.LittleEndian.PutUint32(sec[at+4:], t)
	}
	p := dir(0, len(types))
	for _, t := range types {
		put(p, t, typeDir[t], true)
		p += 8
	}
	i := 0
	for _, t := range types {
		p := dir(typeDir[t], len(byType[t]))
		for _, r := range byType[t] {
			put(p, r.id, langDir[i], true)
			p += 8
			put(dir(langDir[i], 1), langUS, entry[i], false)
			binary.LittleEndian.PutUint32(sec[entry[i]:], uint32(data[i])) // relocated below
			binary.LittleEndian.PutUint32(sec[entry[i]+4:], uint32(len(r.data)))
			copy(sec[data[i]:], r.data)
			i++
		}
	}

	const hdr, secHdr = 20, 40
	relocAt := hdr + secHdr + len(sec)
	symAt := relocAt + 10*len(res)
	b := new(bytes.Buffer)
	le(b, uint16(0x8664), uint16(1), uint32(0), uint32(symAt), uint32(1), uint16(0), uint16(0))
	b.WriteString(".rsrc\x00\x00\x00")
	le(b, uint32(0), uint32(0), uint32(len(sec)), uint32(hdr+secHdr), uint32(relocAt), uint32(0),
		uint16(len(res)), uint16(0), uint32(0x40000040)) // initialized data, readable
	b.Write(sec)
	for _, e := range entry {
		le(b, uint32(e), uint32(0), uint16(3)) // IMAGE_REL_AMD64_ADDR32NB against symbol 0
	}
	b.WriteString(".rsrc\x00\x00\x00")
	le(b, uint32(0), int16(1), uint16(0), uint8(3), uint8(0)) // section 1, static
	le(b, uint32(4))                                          // empty string table
	return b.Bytes()
}

func le(b *bytes.Buffer, vs ...any) {
	for _, v := range vs {
		_ = binary.Write(b, binary.LittleEndian, v)
	}
}

func pad4(b *bytes.Buffer) {
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

func utf16z(s string) []byte {
	if strings.ContainsRune(s, 0) {
		panic("NUL in resource string")
	}
	u := append(utf16.Encode([]rune(s)), 0)
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

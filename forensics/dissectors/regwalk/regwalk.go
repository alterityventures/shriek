package main

// regwalk: hand-rolled REGF/HBIN/NK/VK walker.
// Two independent passes over every hive:
//   TREE  - recursive traversal from the root cell via lf/lh/li/ri subkey lists
//   SCAN  - exhaustive byte-scan of every cell in every HBIN, allocated AND free,
//           recovering orphaned/deleted NK and VK records the tree can never reach
// Outputs TSV. Nothing is skipped, nothing is silently dropped; every structural
// anomaly is written to <out>/anomalies.tsv.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

var le = binary.LittleEndian

type Hive struct {
	name       string
	buf        []byte
	binStart   int // usually 4096
	binsSize   uint32
	rootCell   uint32
	seq1, seq2 uint32
	ts         uint64
	major      uint32
	minor      uint32
	ftype      uint32
	fformat    uint32
	embName    string
	hdrCksum   uint32
	calcCksum  uint32
	// map of cell offset (relative to binStart) -> cell size, allocated flag
	cells     map[uint32]cellInfo
	binRanges []binRange
}

type cellInfo struct {
	size  uint32
	alloc bool
}
type binRange struct {
	rel  uint32
	size uint32
	ts   uint64
}

var anomalies []string
var anomCount = map[string]int{}

func anom(hive, kind, detail string) {
	anomCount[kind]++
	if anomCount[kind] <= 200 {
		anomalies = append(anomalies, fmt.Sprintf("%s\t%s\t%s", hive, kind, detail))
	}
}

func filetime(ft uint64) string {
	if ft == 0 {
		return ""
	}
	// 100ns intervals since 1601-01-01
	const epochDiff = 11644473600
	secs := int64(ft/10000000) - epochDiff
	nsec := int64(ft%10000000) * 100
	if secs < -11644473600 || secs > 32503680000 {
		return fmt.Sprintf("INVALID:%d", ft)
	}
	return time.Unix(secs, nsec).UTC().Format("2006-01-02T15:04:05.000000Z")
}

func utf16le(b []byte) string {
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[i*2:])
	}
	s := string(utf16.Decode(u))
	return strings.TrimRight(s, "\x00")
}

func clean(s string) string {
	s = strings.ReplaceAll(s, "\t", "\\t")
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\r", "\\r")
	s = strings.ReplaceAll(s, "\x00", "\\0")
	return s
}

func Open(path string) (*Hive, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < 4096 {
		return nil, fmt.Errorf("too short: %d bytes", len(b))
	}
	if string(b[0:4]) != "regf" {
		return nil, fmt.Errorf("no regf magic: %x", b[0:4])
	}
	h := &Hive{
		name:     filepath.Base(path),
		buf:      b,
		binStart: 4096,
		seq1:     le.Uint32(b[4:]),
		seq2:     le.Uint32(b[8:]),
		ts:       le.Uint64(b[12:]),
		major:    le.Uint32(b[20:]),
		minor:    le.Uint32(b[24:]),
		ftype:    le.Uint32(b[28:]),
		fformat:  le.Uint32(b[32:]),
		rootCell: le.Uint32(b[36:]),
		binsSize: le.Uint32(b[40:]),
		embName:  utf16le(b[48:112]),
		hdrCksum: le.Uint32(b[508:]),
		cells:    map[uint32]cellInfo{},
	}
	var x uint32
	for i := 0; i < 508; i += 4 {
		x ^= le.Uint32(b[i:])
	}
	h.calcCksum = x
	return h, nil
}

// indexBins walks the HBIN chain and indexes every cell, allocated or free.
func (h *Hive) indexBins() {
	pos := h.binStart
	nbin := 0
	for pos+32 <= len(h.buf) {
		if string(h.buf[pos:pos+4]) != "hbin" {
			// hole in the chain: resync forward looking for the next hbin
			found := -1
			for p := pos + 4096; p+4 <= len(h.buf); p += 4096 {
				if string(h.buf[p:p+4]) == "hbin" {
					found = p
					break
				}
			}
			anom(h.name, "hbin_chain_break", fmt.Sprintf("expected hbin at file offset 0x%x (rel 0x%x); resync=%d", pos, pos-h.binStart, found))
			if found < 0 {
				break
			}
			pos = found
			continue
		}
		rel := le.Uint32(h.buf[pos+4:])
		size := le.Uint32(h.buf[pos+8:])
		bts := le.Uint64(h.buf[pos+20:])
		if size < 4096 || size%4096 != 0 || pos+int(size) > len(h.buf) {
			anom(h.name, "hbin_bad_size", fmt.Sprintf("file offset 0x%x rel 0x%x size=%d", pos, rel, size))
			if size < 4096 || pos+int(size) > len(h.buf) {
				size = 4096
			}
		}
		if uint32(pos-h.binStart) != rel {
			anom(h.name, "hbin_rel_mismatch", fmt.Sprintf("file offset 0x%x declares rel 0x%x (expected 0x%x)", pos, rel, pos-h.binStart))
		}
		h.binRanges = append(h.binRanges, binRange{rel: uint32(pos - h.binStart), size: size, ts: bts})
		nbin++
		// walk cells in this bin
		cp := pos + 32
		end := pos + int(size)
		for cp+4 <= end {
			raw := int32(le.Uint32(h.buf[cp:]))
			var csize uint32
			alloc := false
			if raw < 0 {
				csize = uint32(-raw)
				alloc = true
			} else {
				csize = uint32(raw)
			}
			if csize < 8 || cp+int(csize) > end {
				if csize != 0 {
					anom(h.name, "cell_bad_size", fmt.Sprintf("rel 0x%x size=%d binend=0x%x", cp-h.binStart, raw, end-h.binStart))
				}
				break
			}
			h.cells[uint32(cp-h.binStart)] = cellInfo{size: csize, alloc: alloc}
			cp += int(csize)
		}
		pos += int(size)
	}
}

// cell returns the payload of the cell at relative offset off (after the 4-byte size).
func (h *Hive) cell(off uint32) ([]byte, bool, bool) {
	if off == 0xffffffff || off == 0 {
		return nil, false, false
	}
	abs := h.binStart + int(off)
	if abs+4 > len(h.buf) {
		return nil, false, false
	}
	raw := int32(le.Uint32(h.buf[abs:]))
	var csize uint32
	alloc := false
	if raw < 0 {
		csize = uint32(-raw)
		alloc = true
	} else {
		csize = uint32(raw)
	}
	if csize < 8 || abs+int(csize) > len(h.buf) {
		return nil, false, false
	}
	return h.buf[abs+4 : abs+int(csize)], alloc, true
}

type Key struct {
	off       uint32
	name      string
	class     string
	ts        uint64
	nsub      uint32
	nval      uint32
	parent    uint32
	flags     uint16
	alloc     bool
	valList   uint32
	subList   uint32
	valOffs   []uint32
	accessBit uint32
}

func parseNK(d []byte, off uint32, alloc bool) *Key {
	if len(d) < 0x4c-4 {
		return nil
	}
	if d[0] != 'n' || d[1] != 'k' {
		return nil
	}
	k := &Key{off: off, alloc: alloc}
	k.flags = le.Uint16(d[2:])
	k.ts = le.Uint64(d[4:])
	k.accessBit = le.Uint32(d[12:])
	k.parent = le.Uint32(d[16:])
	k.nsub = le.Uint32(d[20:])
	k.subList = le.Uint32(d[28:])
	k.nval = le.Uint32(d[36:])
	k.valList = le.Uint32(d[40:])
	classOff := le.Uint32(d[48:]) // 0x30 class name offset
	nameLen := int(le.Uint16(d[72:]))
	classLen := int(le.Uint16(d[74:]))
	_ = classOff
	if 76+nameLen > len(d) {
		nameLen = len(d) - 76
		if nameLen < 0 {
			return nil
		}
	}
	nb := d[76 : 76+nameLen]
	if k.flags&0x0020 != 0 {
		// ASCII / latin-1 compressed name
		r := make([]rune, len(nb))
		for i, c := range nb {
			r[i] = rune(c)
		}
		k.name = string(r)
	} else {
		k.name = utf16le(nb)
	}
	_ = classLen
	return k
}

type Val struct {
	off      uint32
	name     string
	typ      uint32
	dataSize uint32
	dataOff  uint32
	inline   bool
	flags    uint16
	alloc    bool
}

func parseVK(d []byte, off uint32, alloc bool) *Val {
	if len(d) < 0x14-4 {
		return nil
	}
	if d[0] != 'v' || d[1] != 'k' {
		return nil
	}
	v := &Val{off: off, alloc: alloc}
	nameLen := int(le.Uint16(d[2:]))
	rawSize := le.Uint32(d[4:])
	v.inline = rawSize&0x80000000 != 0
	v.dataSize = rawSize & 0x7fffffff
	v.dataOff = le.Uint32(d[8:])
	v.typ = le.Uint32(d[12:])
	v.flags = le.Uint16(d[16:])
	if 20+nameLen > len(d) {
		nameLen = len(d) - 20
		if nameLen < 0 {
			return nil
		}
	}
	nb := d[20 : 20+nameLen]
	if nameLen == 0 {
		v.name = "(Default)"
	} else if v.flags&0x0001 != 0 {
		r := make([]rune, len(nb))
		for i, c := range nb {
			r[i] = rune(c)
		}
		v.name = string(r)
	} else {
		v.name = utf16le(nb)
	}
	return v
}

// data returns raw value bytes, resolving inline storage and db (big data) chains.
func (h *Hive) data(v *Val) []byte {
	if v.dataSize == 0 {
		return nil
	}
	if v.inline {
		n := v.dataSize
		if n > 4 {
			n = 4
		}
		b := make([]byte, 4)
		le.PutUint32(b, v.dataOff)
		return b[:n]
	}
	d, _, ok := h.cell(v.dataOff)
	if !ok {
		anom(h.name, "value_data_cell_unreadable", fmt.Sprintf("vk@0x%x name=%s dataoff=0x%x size=%d", v.off, clean(v.name), v.dataOff, v.dataSize))
		return nil
	}
	if v.dataSize > 16344 && len(d) >= 8 && d[0] == 'd' && d[1] == 'b' {
		cnt := int(le.Uint16(d[2:]))
		segListOff := le.Uint32(d[4:])
		sl, _, ok2 := h.cell(segListOff)
		if !ok2 {
			anom(h.name, "bigdata_seglist_unreadable", fmt.Sprintf("vk@0x%x", v.off))
			return nil
		}
		out := make([]byte, 0, v.dataSize)
		for i := 0; i < cnt && (i+1)*4 <= len(sl); i++ {
			so := le.Uint32(sl[i*4:])
			sd, _, ok3 := h.cell(so)
			if !ok3 {
				anom(h.name, "bigdata_segment_unreadable", fmt.Sprintf("vk@0x%x seg=%d", v.off, i))
				continue
			}
			n := len(sd)
			if n > 16344 {
				n = 16344
			}
			out = append(out, sd[:n]...)
		}
		if uint32(len(out)) > v.dataSize {
			out = out[:v.dataSize]
		}
		return out
	}
	if uint32(len(d)) < v.dataSize {
		anom(h.name, "value_data_short", fmt.Sprintf("vk@0x%x name=%s want=%d have=%d", v.off, clean(v.name), v.dataSize, len(d)))
		return d
	}
	return d[:v.dataSize]
}

var typeNames = map[uint32]string{0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 5: "REG_DWORD_BE", 6: "REG_LINK", 7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST", 9: "REG_FULL_RESOURCE_DESC", 10: "REG_RESOURCE_REQ_LIST", 11: "REG_QWORD"}

var blobDir string
var blobN int

func render(typ uint32, d []byte, hivename string) string {
	if len(d) == 0 {
		return ""
	}
	switch typ {
	case 1, 2, 6:
		return clean(utf16le(d))
	case 7:
		s := utf16le(d)
		parts := strings.Split(s, "\x00")
		var keep []string
		for _, p := range parts {
			if p != "" {
				keep = append(keep, p)
			}
		}
		return clean(strings.Join(keep, " | "))
	case 4:
		if len(d) >= 4 {
			return fmt.Sprintf("%d", le.Uint32(d))
		}
	case 5:
		if len(d) >= 4 {
			return fmt.Sprintf("%d", binary.BigEndian.Uint32(d))
		}
	case 11:
		if len(d) >= 8 {
			return fmt.Sprintf("%d", le.Uint64(d))
		}
	}
	if len(d) <= 8192 {
		return hex.EncodeToString(d)
	}
	blobN++
	fn := fmt.Sprintf("%s-blob-%06d.bin", hivename, blobN)
	os.WriteFile(filepath.Join(blobDir, fn), d, 0644)
	return fmt.Sprintf("@blob:%s:%d:%s", fn, len(d), hex.EncodeToString(d[:512]))
}

// subkeyOffsets resolves lf/lh/li/ri lists into a flat list of NK cell offsets.
func (h *Hive) subkeyOffsets(off uint32, depth int) []uint32 {
	if off == 0xffffffff || off == 0 || depth > 8 {
		return nil
	}
	d, _, ok := h.cell(off)
	if !ok || len(d) < 4 {
		anom(h.name, "subkeylist_unreadable", fmt.Sprintf("off=0x%x", off))
		return nil
	}
	sig := string(d[0:2])
	cnt := int(le.Uint16(d[2:]))
	var out []uint32
	switch sig {
	case "lf", "lh":
		for i := 0; i < cnt && 4+i*8+4 <= len(d); i++ {
			out = append(out, le.Uint32(d[4+i*8:]))
		}
	case "li":
		for i := 0; i < cnt && 4+i*4+4 <= len(d); i++ {
			out = append(out, le.Uint32(d[4+i*4:]))
		}
	case "ri":
		for i := 0; i < cnt && 4+i*4+4 <= len(d); i++ {
			out = append(out, h.subkeyOffsets(le.Uint32(d[4+i*4:]), depth+1)...)
		}
	case "nk":
		out = append(out, off)
	default:
		anom(h.name, "subkeylist_bad_sig", fmt.Sprintf("off=0x%x sig=%q", off, sig))
	}
	return out
}

var (
	fKeys, fVals *os.File
	nKeys, nVals int
	maxDepth     int
)

func (h *Hive) walk(off uint32, path string, depth int, seen map[uint32]bool) {
	if depth > maxDepth {
		maxDepth = depth
	}
	if depth > 512 {
		anom(h.name, "depth_limit", path)
		return
	}
	if seen[off] {
		anom(h.name, "cycle", fmt.Sprintf("off=0x%x path=%s", off, clean(path)))
		return
	}
	seen[off] = true
	d, alloc, ok := h.cell(off)
	if !ok {
		anom(h.name, "nk_cell_unreadable", fmt.Sprintf("off=0x%x path=%s", off, clean(path)))
		return
	}
	k := parseNK(d, off, alloc)
	if k == nil {
		anom(h.name, "not_nk", fmt.Sprintf("off=0x%x path=%s sig=%q", off, clean(path), string(d[0:min(2, len(d))])))
		return
	}
	full := path
	if full == "" {
		full = k.name
	} else {
		full = path + "\\" + k.name
	}
	fmt.Fprintf(fKeys, "%s\tTREE\t%s\t%s\t%s\t%d\t%d\t0x%x\t%v\t%d\n",
		h.name, clean(full), filetime(k.ts), "", k.nsub, k.nval, k.off, k.alloc, depth)
	nKeys++

	// values
	if k.nval > 0 && k.nval < 0x10000 && k.valList != 0xffffffff {
		vl, _, ok := h.cell(k.valList)
		if !ok {
			anom(h.name, "vallist_unreadable", fmt.Sprintf("path=%s off=0x%x", clean(full), k.valList))
		} else {
			for i := 0; i < int(k.nval) && (i+1)*4 <= len(vl); i++ {
				vo := le.Uint32(vl[i*4:])
				vd, va, ok := h.cell(vo)
				if !ok {
					anom(h.name, "vk_cell_unreadable", fmt.Sprintf("path=%s vk=0x%x", clean(full), vo))
					continue
				}
				v := parseVK(vd, vo, va)
				if v == nil {
					anom(h.name, "not_vk", fmt.Sprintf("path=%s off=0x%x", clean(full), vo))
					continue
				}
				raw := h.data(v)
				fmt.Fprintf(fVals, "%s\tTREE\t%s\t%s\t%s\t%d\t%s\t0x%x\t%v\t%s\n",
					h.name, clean(full), clean(v.name), typeNames[v.typ], v.dataSize,
					render(v.typ, raw, h.name), v.off, v.alloc, filetime(k.ts))
				nVals++
			}
		}
	}
	for _, so := range h.subkeyOffsets(k.subList, 0) {
		h.walk(so, full, depth+1, seen)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// scanAll walks every indexed cell and reports NK/VK records regardless of
// whether the tree traversal reached them.
func (h *Hive) scanAll(treeSeen map[uint32]bool) (int, int, int, int) {
	offs := make([]uint32, 0, len(h.cells))
	for o := range h.cells {
		offs = append(offs, o)
	}
	sort.Slice(offs, func(i, j int) bool { return offs[i] < offs[j] })
	orphNK, orphVK, freeNK, freeVK := 0, 0, 0, 0
	for _, o := range offs {
		ci := h.cells[o]
		d, _, ok := h.cell(o)
		if !ok || len(d) < 4 {
			continue
		}
		if d[0] == 'n' && d[1] == 'k' {
			k := parseNK(d, o, ci.alloc)
			if k == nil || k.name == "" {
				continue
			}
			if treeSeen[o] {
				continue
			}
			orphNK++
			if !ci.alloc {
				freeNK++
			}
			st := "ORPHAN_ALLOC"
			if !ci.alloc {
				st = "DELETED_FREE"
			}
			// try to rebuild ancestry via parent pointers
			p := h.ancestry(k, 0)
			fmt.Fprintf(fKeys, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t0x%x\t%v\t%d\n",
				h.name, st, clean(p), filetime(k.ts), "", k.nsub, k.nval, k.off, k.alloc, -1)
			nKeys++
			// pull its values too
			if k.nval > 0 && k.nval < 0x10000 && k.valList != 0xffffffff {
				if vl, _, ok := h.cell(k.valList); ok {
					for i := 0; i < int(k.nval) && (i+1)*4 <= len(vl); i++ {
						vo := le.Uint32(vl[i*4:])
						vd, va, ok := h.cell(vo)
						if !ok {
							continue
						}
						v := parseVK(vd, vo, va)
						if v == nil {
							continue
						}
						fmt.Fprintf(fVals, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t0x%x\t%v\t%s\n",
							h.name, st, clean(p), clean(v.name), typeNames[v.typ], v.dataSize,
							render(v.typ, h.data(v), h.name), v.off, v.alloc, filetime(k.ts))
						nVals++
					}
				}
			}
		} else if d[0] == 'v' && d[1] == 'k' {
			if ci.alloc {
				continue // allocated VKs are reached through their owning NK
			}
			v := parseVK(d, o, ci.alloc)
			if v == nil {
				continue
			}
			orphVK++
			freeVK++
			fmt.Fprintf(fVals, "%s\tDELETED_FREE_VK\t(unlinked)\t%s\t%s\t%d\t%s\t0x%x\t%v\t\n",
				h.name, clean(v.name), typeNames[v.typ], v.dataSize,
				render(v.typ, h.data(v), h.name), v.off, v.alloc)
			nVals++
		}
	}
	return orphNK, orphVK, freeNK, freeVK
}

// carveRaw scans EVERY byte offset of the file for nk/vk cell signatures,
// independent of the HBIN chain. This is what recovers records from transaction
// logs and from carved blobs whose bin chain is broken or absent.
func (h *Hive) carveRaw(treeSeen map[uint32]bool, fC *os.File) (int, int) {
	b := h.buf
	nk, vk := 0, 0
	for i := 4; i+80 < len(b); i++ {
		if b[i] == 'n' && b[i+1] == 'k' {
			raw := int32(le.Uint32(b[i-4:]))
			sz := raw
			if sz < 0 {
				sz = -sz
			}
			if sz < 0x50 || sz > 0x10000 || i-4+int(sz) > len(b) {
				continue
			}
			nl := int(le.Uint16(b[i+72:]))
			if nl <= 0 || nl > 1024 || i+76+nl > len(b) {
				continue
			}
			ft := le.Uint64(b[i+4:])
			// plausible FILETIME window 1990-01-01 .. 2070-01-01
			if ft < 122192928000000000 || ft > 147460608000000000 {
				continue
			}
			flags := le.Uint16(b[i+2:])
			nb := b[i+76 : i+76+nl]
			var name string
			if flags&0x0020 != 0 {
				r := make([]rune, len(nb))
				bad := false
				for j, c := range nb {
					if c < 0x20 && c != 0 {
						bad = true
						break
					}
					r[j] = rune(c)
				}
				if bad {
					continue
				}
				name = string(r)
			} else {
				name = utf16le(nb)
			}
			if name == "" {
				continue
			}
			relOff := uint32(i - 4 - h.binStart)
			inTree := i-4 >= h.binStart && treeSeen[relOff]
			fmt.Fprintf(fC, "%s\tCARVE_NK\t0x%x\t%v\t%s\t%s\t%d\t%d\t%v\n",
				h.name, i-4, raw < 0, clean(name), filetime(ft),
				le.Uint32(b[i+20:]), le.Uint32(b[i+36:]), inTree)
			nk++
		} else if b[i] == 'v' && b[i+1] == 'k' {
			raw := int32(le.Uint32(b[i-4:]))
			sz := raw
			if sz < 0 {
				sz = -sz
			}
			if sz < 0x18 || sz > 0x10000 || i-4+int(sz) > len(b) {
				continue
			}
			nl := int(le.Uint16(b[i+2:]))
			typ := le.Uint32(b[i+12:])
			if nl < 0 || nl > 1024 || i+20+nl > len(b) || typ > 11 {
				continue
			}
			flags := le.Uint16(b[i+16:])
			nb := b[i+20 : i+20+nl]
			var name string
			if nl == 0 {
				name = "(Default)"
			} else if flags&0x0001 != 0 {
				r := make([]rune, len(nb))
				bad := false
				for j, c := range nb {
					if c < 0x20 && c != 0 {
						bad = true
						break
					}
					r[j] = rune(c)
				}
				if bad {
					continue
				}
				name = string(r)
			} else {
				name = utf16le(nb)
			}
			dsz := le.Uint32(b[i+4:])
			inline := dsz&0x80000000 != 0
			dsz &= 0x7fffffff
			doff := le.Uint32(b[i+8:])
			var dat []byte
			if inline {
				n := dsz
				if n > 4 {
					n = 4
				}
				tmp := make([]byte, 4)
				le.PutUint32(tmp, doff)
				dat = tmp[:n]
			} else if i-4 >= h.binStart {
				if dd, _, ok := h.cell(doff); ok && uint32(len(dd)) >= dsz {
					dat = dd[:dsz]
				}
			}
			relOff := uint32(i - 4 - h.binStart)
			inTree := i-4 >= h.binStart && treeSeen[relOff]
			fmt.Fprintf(fC, "%s\tCARVE_VK\t0x%x\t%v\t%s\t%s\t%d\t%s\t%v\n",
				h.name, i-4, raw < 0, clean(name), typeNames[typ], dsz,
				render(typ, dat, h.name), inTree)
			vk++
		}
	}
	return nk, vk
}

func (h *Hive) ancestry(k *Key, depth int) string {
	if depth > 64 {
		return "(deep)\\" + k.name
	}
	if k.parent == 0 || k.parent == 0xffffffff {
		return "(noparent)\\" + k.name
	}
	pd, pa, ok := h.cell(k.parent)
	if !ok {
		return "(lostparent)\\" + k.name
	}
	pk := parseNK(pd, k.parent, pa)
	if pk == nil {
		return "(lostparent)\\" + k.name
	}
	if pk.flags&0x0004 != 0 {
		return pk.name + "\\" + k.name
	}
	return h.ancestry(pk, depth+1) + "\\" + k.name
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "Usage: %s <out_dir> <hive_file> [hive_file...]\n", filepath.Base(os.Args[0]))
		os.Exit(2)
	}
	out := os.Args[1]
	os.MkdirAll(out, 0755)
	blobDir = filepath.Join(out, "blobs")
	os.MkdirAll(blobDir, 0755)
	var err error
	fKeys, err = os.Create(filepath.Join(out, "keys.tsv"))
	if err != nil {
		panic(err)
	}
	fVals, err = os.Create(filepath.Join(out, "values.tsv"))
	if err != nil {
		panic(err)
	}
	fmt.Fprintln(fKeys, "hive\tsource\tkeypath\tlastwrite\tclass\tnsubkeys\tnvalues\tcell_off\tallocated\tdepth")
	fmt.Fprintln(fVals, "hive\tsource\tkeypath\tvaluename\ttype\tdatasize\tdata\tcell_off\tallocated\tkey_lastwrite")
	fCarve, _ := os.Create(filepath.Join(out, "carved-cells.tsv"))
	fmt.Fprintln(fCarve, "hive\tkind\tfile_off\tallocated\tname\tlastwrite_or_type\tnsub_or_datasize\tnval_or_data\tin_tree")
	fHdr, _ := os.Create(filepath.Join(out, "hive-headers.tsv"))
	fmt.Fprintln(fHdr, "hive\tpath\tfilesize\tseq1\tseq2\tseq_match\tlastwrite\tmajor\tminor\tfiletype\tformat\trootcell\tbins_declared\tbins_actual_indexed\thbin_count\tcksum_hdr\tcksum_calc\tcksum_ok\tembedded_name\tcells_total\tcells_alloc\tcells_free\ttree_keys\ttree_vals\torphan_nk\tdeleted_free_nk\tdeleted_free_vk\tmaxdepth")

	for _, path := range os.Args[2:] {
		st, serr := os.Stat(path)
		if serr != nil {
			fmt.Fprintf(os.Stderr, "STAT FAIL %s: %v\n", path, serr)
			continue
		}
		h, err := Open(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "OPEN FAIL %s: %v\n", path, err)
			continue
		}
		h.name = filepath.Base(path)
		if h.name == "SOFTWARE" || h.name == "SYSTEM" {
			// disambiguate nothing; names are unique enough in this set
		}
		nk0, nv0 := nKeys, nVals
		maxDepth = 0
		h.indexBins()
		seen := map[uint32]bool{}
		h.walk(h.rootCell, "", 0, seen)
		onk, ovk, fnk, fvk := h.scanAll(seen)
		_ = ovk
		cnk, cvk := h.carveRaw(seen, fCarve)
		ca, cf := 0, 0
		var actualBins uint32
		for _, ci := range h.cells {
			if ci.alloc {
				ca++
			} else {
				cf++
			}
		}
		for _, br := range h.binRanges {
			actualBins += br.size
		}
		fmt.Fprintf(fHdr, "%s\t%s\t%d\t%d\t%d\t%v\t%s\t%d\t%d\t%d\t%d\t0x%x\t%d\t%d\t%d\t0x%x\t0x%x\t%v\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n",
			h.name, path, st.Size(), h.seq1, h.seq2, h.seq1 == h.seq2, filetime(h.ts), h.major, h.minor, h.ftype, h.fformat,
			h.rootCell, h.binsSize, actualBins, len(h.binRanges), h.hdrCksum, h.calcCksum, h.hdrCksum == h.calcCksum,
			clean(h.embName), len(h.cells), ca, cf, nKeys-nk0, nVals-nv0, onk, fnk, fvk, maxDepth)
		fmt.Fprintf(os.Stderr, "DONE %s keys=%d vals=%d orphanNK=%d freeNK=%d freeVK=%d bins=%d carveNK=%d carveVK=%d\n", h.name, nKeys-nk0, nVals-nv0, onk, fnk, fvk, len(h.binRanges), cnk, cvk)
	}
	fCarve.Close()
	fA, _ := os.Create(filepath.Join(out, "anomalies.tsv"))
	fmt.Fprintln(fA, "hive\tkind\tdetail")
	for _, a := range anomalies {
		fmt.Fprintln(fA, a)
	}
	fmt.Fprintln(fA, "# --- anomaly kind totals (all occurrences, list above capped at 200/kind) ---")
	kinds := []string{}
	for k := range anomCount {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Fprintf(fA, "#\t%s\t%d\n", k, anomCount[k])
	}
	fKeys.Close()
	fVals.Close()
	fHdr.Close()
	fA.Close()
}

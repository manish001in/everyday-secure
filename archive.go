package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
)

// The release holds one compressed file, cves.zip, which holds the records.
// Nothing in the inner archive can be reached without reading what comes
// before it, so it is read once from front to back and never written out.
const (
	inner           = "cves.zip"
	maxMemberPacked = 64 << 20
	maxMemberPlain  = 256 << 20
)

func layout(format string, args ...any) error { return refuse("layout", format, args...) }

// members calls visit for each file of the inner archive. The data is only
// valid during the call.
func members(archive io.ReaderAt, size int64, visit func(name string, data []byte) error) error {
	outer, err := zip.NewReader(archive, size)
	if err != nil {
		return layout("%v", err)
	}
	if len(outer.File) != 1 || outer.File[0].Name != inner {
		return layout("expected only %s in the release", inner)
	}
	f, err := outer.File[0].Open()
	if err != nil {
		return layout("%v", err)
	}
	defer f.Close()
	return files(f, visit)
}

// files does the same for one archive that is read from front to back.
func files(archive io.Reader, visit func(name string, data []byte) error) error {
	in := bufio.NewReaderSize(archive, 1<<20)
	le := binary.LittleEndian
	unpack := flate.NewReader(nil)
	var packed, plain bytes.Buffer
	// The files and the table of contents behind them must tell the same
	// story, or a cut or patched archive could lose records unseen.
	files, table := sha256.New(), sha256.New()
	var offset uint64
	for {
		sig, err := in.Peek(4)
		if err != nil {
			return layout("it ends before its table of contents")
		}
		if le.Uint32(sig) != 0x04034b50 {
			break
		}
		var h [30]byte
		if _, err := io.ReadFull(in, h[:]); err != nil {
			return layout("%v", err)
		}
		method, crc := le.Uint16(h[8:]), le.Uint32(h[14:])
		packedSize, plainSize := le.Uint32(h[18:]), le.Uint32(h[22:])
		nameSize, extraSize := int(le.Uint16(h[26:])), int(le.Uint16(h[28:]))
		if flags := le.Uint16(h[6:]); flags != 0 || packedSize > maxMemberPacked || plainSize > maxMemberPlain {
			return layout("a file with flags %#x, %d bytes packed and %d unpacked", flags, packedSize, plainSize)
		}
		name := make([]byte, nameSize)
		if _, err := io.ReadFull(in, name); err != nil {
			return layout("%v", err)
		}
		if _, err := in.Discard(extraSize); err != nil {
			return layout("%v", err)
		}
		packed.Reset()
		if _, err := io.CopyN(&packed, in, int64(packedSize)); err != nil {
			return layout("%s is cut short", name)
		}
		note(files, h[8:10], h[14:26], uint32(offset), name)
		offset += uint64(30 + nameSize + extraSize + int(packedSize))

		data := packed.Bytes()
		if method == zip.Deflate {
			rest := bytes.NewReader(data)
			if err := unpack.(flate.Resetter).Reset(rest, nil); err != nil {
				return err
			}
			plain.Reset()
			if _, err := io.Copy(&plain, io.LimitReader(unpack, int64(plainSize)+1)); err != nil || rest.Len() != 0 {
				return layout("%s cannot be unpacked", name)
			}
			data = plain.Bytes()
		} else if method != zip.Store {
			return layout("%s uses packing method %d", name, method)
		}
		if len(data) != int(plainSize) || crc32.ChecksumIEEE(data) != crc {
			return layout("%s does not match its checksum", name)
		}
		if err := visit(string(name), data); err != nil {
			return err
		}
	}
	for {
		sig, err := in.Peek(4)
		if err != nil {
			return layout("its table of contents is cut short")
		}
		if s := le.Uint32(sig); s == 0x06064b50 || s == 0x06054b50 {
			break
		} else if s != 0x02014b50 {
			return layout("something unknown between the files")
		}
		var h [46]byte
		if _, err := io.ReadFull(in, h[:]); err != nil {
			return layout("%v", err)
		}
		name := make([]byte, le.Uint16(h[28:]))
		if _, err := io.ReadFull(in, name); err != nil {
			return layout("%v", err)
		}
		if _, err := in.Discard(int(le.Uint16(h[30:])) + int(le.Uint16(h[32:]))); err != nil {
			return layout("%v", err)
		}
		note(table, h[10:12], h[16:28], le.Uint32(h[42:]), name)
	}
	if !bytes.Equal(files.Sum(nil), table.Sum(nil)) {
		return layout("its files and its table of contents differ")
	}
	// Reading to the end makes an outer archive check its own checksum.
	if _, err := io.Copy(io.Discard, in); err != nil {
		return layout("%v", err)
	}
	return nil
}

// note adds one file's method, checksum, sizes, place and name.
func note(w io.Writer, method, sums []byte, offset uint32, name []byte) {
	fmt.Fprintf(w, "%x %x %d %q\n", method, sums, offset, name)
}

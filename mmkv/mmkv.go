// Package mmkv reads Tencent MMKV key-value store files read-only.
//
// File layout:
//
//	[0:4] uint32 little-endian: size of the data region
//	[4:4+size] data region: varint items-size, then entries of
//	    varint key-len, key bytes, varint value-len, value container
//	rest: zero padding
//
// The sibling "<name>.crc" file is MMKVMetaInfo (32 bytes):
// crc u32, version u32, sequence u32, aesVector[16], actualSize u32.
package mmkv

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"unicode/utf8"
)

const (
	headerLen       = 4
	metaLen         = 32
	metaVectorStart = 12
	metaVectorEnd   = 28
	metaSizeOffset  = 28
	metaSizeVersion = 3
	maxVarintBytes  = 10
)

var errVarint = errors.New("mmkv: malformed varint")

// Entry is one record in an MMKV data region. MMKV is append-only between
// rewrites, so the same key can appear multiple times; later records win.
type Entry struct {
	Key     string `json:"key"`
	Type    string `json:"type"` // string, int, bytes, deleted
	Value   any    `json:"value"`
	RawSize int    `json:"rawSize"`
	Deleted bool   `json:"deleted,omitempty"`
}

// Store is the decoded contents of one MMKV file.
type Store struct {
	Path       string  `json:"path"`
	FileSize   int     `json:"fileSize"`
	RegionSize int     `json:"regionSize"`
	MetaCRC    uint32  `json:"metaCrc,omitempty"`
	MetaVer    uint32  `json:"metaVersion,omitempty"`
	Encrypted  bool    `json:"encrypted"`
	History    []Entry `json:"history"`   // every record in file order
	Items      []Entry `json:"items"`     // latest value per key, deletions removed
	Unread     int     `json:"unread,omitempty"`
}

// Options controls decryption and recovery of a store.
type Options struct {
	Key     string // AES key; ignored for plaintext stores
	AES256  bool   // MMKV default is AES-128 with a zero-padded/truncated key
	Recover bool   // recover records from a store whose recorded size is 0
}

type metaInfo struct {
	version   uint32
	vector    []byte // nil when all zero
	actual    uint32
	hasActual bool
	crc       uint32
}

// ReadFile opens and parses an MMKV store at path.
func ReadFile(path string, opts Options) (*Store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) < headerLen {
		return nil, fmt.Errorf("mmkv: file is shorter than the 4-byte header")
	}
	meta := readMeta(path, data)
	regionSize := regionSize(data, meta)
	store := &Store{Path: path, FileSize: len(data), RegionSize: regionSize}
	if meta != nil {
		store.MetaCRC = meta.crc
		store.MetaVer = meta.version
	}

	var vector []byte
	if meta != nil {
		vector = meta.vector
	}

	if regionSize == 0 {
		if !opts.Recover {
			store.History = []Entry{}
			store.Items = []Entry{}
			return store, nil
		}
		history, ok := recoverResetRegion(data[headerLen:])
		if !ok {
			history = []Entry{}
		}
		store.History = history
		store.Items = collapse(history)
		return store, nil
	}
	if headerLen+regionSize > len(data) {
		return nil, fmt.Errorf("mmkv: recorded data size %d runs past end of file (%d bytes)", regionSize, len(data))
	}
	region := data[headerLen : headerLen+regionSize]

	history, unread := walk(region)
	if unread == 0 {
		store.History = history
		store.Items = collapse(history)
		return store, nil
	}

	// The region does not parse cleanly as plaintext. Encryption always
	// writes a non-zero IV into the meta file.
	if len(vector) == 0 || allZero(vector) {
		store.History = history
		store.Items = collapse(history)
		store.Unread = unread
		return store, nil
	}
	if opts.Key == "" {
		return nil, fmt.Errorf("mmkv: this store looks AES-encrypted (%d records parsed, %d of %d bytes unread); pass the key to decrypt it", len(history), unread, len(region))
	}
	keyLen := 16
	if opts.AES256 {
		keyLen = 32
	}
	block, err := aes.NewCipher(keyMaterial([]byte(opts.Key), keyLen))
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(region))
	cipher.NewCFBDecrypter(block, vector).XORKeyStream(plain, region)
	history, unread = walk(plain)
	if len(history) == 0 || unread != 0 {
		return nil, fmt.Errorf("mmkv: the supplied key did not decrypt this store")
	}
	store.Encrypted = true
	store.History = history
	store.Items = collapse(history)
	return store, nil
}

func readMeta(path string, data []byte) *metaInfo {
	raw, err := os.ReadFile(path + ".crc")
	if err != nil || len(raw) < metaVectorEnd {
		return nil
	}
	m := &metaInfo{
		crc:     binary.LittleEndian.Uint32(raw[0:4]),
		version: binary.LittleEndian.Uint32(raw[4:8]),
	}
	vec := append([]byte(nil), raw[metaVectorStart:metaVectorEnd]...)
	if !allZero(vec) {
		m.vector = vec
	}
	if len(raw) >= metaLen {
		m.actual = binary.LittleEndian.Uint32(raw[metaSizeOffset:metaLen])
		m.hasActual = true
	}
	return m
}

func regionSize(data []byte, meta *metaInfo) int {
	headerSize := int(binary.LittleEndian.Uint32(data[0:4]))
	if meta != nil && meta.version >= metaSizeVersion && meta.hasActual {
		if int(meta.actual) <= len(data)-headerLen {
			return int(meta.actual)
		}
	}
	return headerSize
}

func keyMaterial(key []byte, size int) []byte {
	out := make([]byte, size)
	copy(out, key)
	return out
}

func walk(region []byte) ([]Entry, int) {
	entries := []Entry{}
	if len(region) == 0 {
		return entries, 0
	}
	_, off, err := readVarint(region, 0)
	if err != nil {
		return entries, len(region)
	}
	end := len(region)
	for off < end {
		keyLen, next, err := readVarint(region, off)
		if err != nil {
			break
		}
		off = next
		if keyLen == 0 || keyLen > uint64(end-off) {
			break
		}
		rawKey := region[off : off+int(keyLen)]
		off += int(keyLen)
		if !utf8.Valid(rawKey) {
			break
		}
		valLen, next, err := readVarint(region, off)
		if err != nil {
			break
		}
		off = next
		if valLen > uint64(end-off) {
			break
		}
		rawVal := append([]byte(nil), region[off:off+int(valLen)]...)
		off += int(valLen)
		entries = append(entries, decodeEntry(string(rawKey), rawVal))
	}
	return entries, end - off
}

func recoverResetRegion(body []byte) ([]Entry, bool) {
	if allZero(body) {
		return nil, false
	}
	entries, unread := walk(body)
	if len(entries) == 0 {
		return nil, false
	}
	if !allZero(body[len(body)-unread:]) {
		return nil, false
	}
	return entries, true
}

func decodeEntry(key string, container []byte) Entry {
	e := Entry{Key: key, RawSize: len(container)}
	if len(container) == 0 {
		e.Type = "deleted"
		e.Deleted = true
		return e
	}
	// String: varint length followed by exactly that many UTF-8 bytes.
	if length, off, err := readVarint(container, 0); err == nil && length == uint64(len(container)-off) {
		body := container[off:]
		if utf8.Valid(body) {
			e.Type = "string"
			e.Value = string(body)
			return e
		}
		e.Type = "bytes"
		e.Value = base64.StdEncoding.EncodeToString(body)
		return e
	}
	// Integer / boolean: a single varint covering the whole container.
	if value, off, err := readVarint(container, 0); err == nil && off == len(container) {
		e.Type = "int"
		e.Value = value
		return e
	}
	// 4- or 8-byte fixed-width float, as written by MMKV for float/double.
	if len(container) == 4 {
		e.Type = "float32?"
		e.Value = float64(math.Float32frombits(binary.LittleEndian.Uint32(container)))
		return e
	}
	if len(container) == 8 {
		e.Type = "float64?"
		e.Value = math.Float64frombits(binary.LittleEndian.Uint64(container))
		return e
	}
	e.Type = "bytes"
	e.Value = base64.StdEncoding.EncodeToString(container)
	return e
}

// collapse keeps the latest non-deleted record per key, ordered by each key's
// last occurrence.
func collapse(history []Entry) []Entry {
	seen := make(map[string]bool, len(history))
	reversed := make([]Entry, 0, len(history))
	for i := len(history) - 1; i >= 0; i-- {
		entry := history[i]
		if seen[entry.Key] {
			continue
		}
		seen[entry.Key] = true
		if entry.Deleted {
			continue
		}
		reversed = append(reversed, entry)
	}
	items := make([]Entry, len(reversed))
	for i := range reversed {
		items[len(reversed)-1-i] = reversed[i]
	}
	return items
}

func readVarint(data []byte, offset int) (uint64, int, error) {
	var result uint64
	var shift uint
	for i := 0; i < maxVarintBytes; i++ {
		if offset >= len(data) {
			return 0, offset, errVarint
		}
		b := data[offset]
		offset++
		result |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return result, offset, nil
		}
		shift += 7
	}
	return 0, offset, errVarint
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

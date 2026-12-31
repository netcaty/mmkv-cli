package mmkv

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func putVarint(dst []byte, n uint64) []byte {
	for n >= 0x80 {
		dst = append(dst, byte(n)|0x80)
		n >>= 7
	}
	return append(dst, byte(n))
}

func encString(s string) []byte {
	out := putVarint(nil, uint64(len(s)))
	return append(out, s...)
}

func encInt(n uint64) []byte {
	return putVarint(nil, n)
}

func record(key string, value []byte) []byte {
	out := putVarint(nil, uint64(len(key)))
	out = append(out, key...)
	out = putVarint(out, uint64(len(value)))
	return append(out, value...)
}

func TestPlainStore(t *testing.T) {
	var body []byte
	body = append(body, record("hello", encString("world"))...)
	body = append(body, record("count", encInt(42))...)
	body = append(body, record("gone", encString("first"))...)
	body = append(body, record("gone", nil)...)
	region := append(putVarint(nil, uint64(len(body))), body...)
	file := make([]byte, 4, 4+len(region))
	binary.LittleEndian.PutUint32(file, uint32(len(region)))
	file = append(file, region...)
	path := filepath.Join(t.TempDir(), "plain")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := ReadFile(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, entry := range store.Items {
		got[entry.Key] = entry.Value
	}
	if got["hello"] != "world" || got["count"] != uint64(42) {
		t.Fatalf("unexpected items: %#v", got)
	}
	if _, exists := got["gone"]; exists || len(store.Items) != 2 {
		t.Fatalf("deleted key should be collapsed: %#v", store.Items)
	}
}

func TestEncryptedStore(t *testing.T) {
	var body []byte
	body = append(body, record("secret", encString("value"))...)
	region := append(putVarint(nil, uint64(len(body))), body...)
	key := []byte("0123456789abcdef")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, 16)
	for i := range iv {
		iv[i] = byte(i + 1)
	}
	encrypted := make([]byte, len(region))
	cipher.NewCFBEncrypter(block, iv).XORKeyStream(encrypted, region)

	dir := t.TempDir()
	path := filepath.Join(dir, "enc")
	file := make([]byte, 4)
	binary.LittleEndian.PutUint32(file, uint32(len(encrypted)))
	file = append(file, encrypted...)
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	meta := make([]byte, 32)
	binary.LittleEndian.PutUint32(meta[0:4], 0)
	binary.LittleEndian.PutUint32(meta[4:8], 3)
	binary.LittleEndian.PutUint32(meta[28:32], uint32(len(encrypted)))
	copy(meta[12:28], iv)
	if err := os.WriteFile(path+".crc", meta, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := ReadFile(path, Options{}); err == nil {
		t.Fatal("expected an error without a key")
	}
	store, err := ReadFile(path, Options{Key: string(key)})
	if err != nil {
		t.Fatal(err)
	}
	if !store.Encrypted || len(store.Items) != 1 || store.Items[0].Value != "value" {
		t.Fatalf("unexpected decrypted store: %#v", store)
	}
	if _, err := ReadFile(path, Options{Key: "wrong"}); err == nil {
		t.Fatal("expected an error with the wrong key")
	}
}

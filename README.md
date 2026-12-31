# mmkv-cli

Read-only Tencent MMKV key-value store inspector written in Go.

- Zero runtime dependencies; single static-friendly executable.
- Plaintext and AES-CFB encrypted stores (AES-128 default, `--aes256` optional).
- Key/value decoding with type guessing: string, int, float32/64 guess, bytes (base64).
- Append history and deletion records (`--all`), latest-value collapse by default.
- Recovery mode for stores whose recorded data size was cleared (`--recover`).

## Install

```bash
# Build from source
go install github.com/netcaty/mmkv-cli/cmd/mmkv-cli@latest

# Or clone and build
git clone https://github.com/netcaty/mmkv-cli
cd mmkv-cli
go build -o mmkv-cli ./cmd/mmkv-cli
```

Windows binaries are attached to GitHub Releases.

## Usage

```text
mmkv-cli dump [flags] <file>        Show key/value pairs (default command)
mmkv-cli ls   [flags] <file>        List keys
mmkv-cli get  [flags] <file> <key>  Print one value
mmkv-cli version
```

`mmkv-cli <file>` is the same as `mmkv-cli dump <file>`.

Flags:

```text
--json      JSON output
--all       Include every record in file order (history and deletions)
--key K     AES key for encrypted stores (UTF-8)
--aes256    Store uses AES-256 (MMKV default is AES-128)
--recover   Recover entries when the recorded region size is 0
```

MMKV's sibling `.crc` metadata file is read automatically; pass the data file, not the `.crc` file.

### Examples

```bash
mmkv-cli dump /path/to/mmkv_store
mmkv-cli ls /path/to/mmkv_store
mmkv-cli get /path/to/mmkv_store SOME_KEY
mmkv-cli dump --json /path/to/mmkv_store
mmkv-cli dump --all /path/to/mmkv_store
mmkv-cli dump --key "0123456789abcdef" /path/to/encrypted_store
mmkv-cli dump --key "your-32-byte-key" --aes256 /path/to/encrypted_store
mmkv-cli dump --recover /path/to/cleared_store
```

## Format notes

```text
[0:4]                uint32 LE  data region size
[4:4+regionSize]     data region: varint items-size, then
                     [varint keyLen][key][varint valLen][value container]...
rest                 zero padding

<file>.crc           32-byte MMKVMetaInfo:
                     0:4 crc, 4:8 version, 8:12 sequence,
                     12:28 aesVector[16], 28:32 actualSize
```

MMKV does not store type tags in the value container, so type detection is heuristic:
a varint-length-prefixed UTF-8 payload is `string`, a whole-container varint is `int`,
4/8-byte containers are marked `float32?`/`float64?`, and everything else is `bytes`
(base64). Float labels are guesses, not authoritative MMKV types.

## Library

The parser lives in package `mmkv`:

```go
import "github.com/netcaty/mmkv-cli/mmkv"

store, err := mmkv.ReadFile(path, mmkv.Options{})
// store.Items    latest value per key
// store.History  every record in file order
```

## Test

```bash
go test ./...
```

## License

Apache-2.0

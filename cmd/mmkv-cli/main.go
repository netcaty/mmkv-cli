// mmkv-cli reads Tencent MMKV store files from the command line.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/netcaty/mmkv-cli/mmkv"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "dump", "list", "ls":
		os.Exit(runDump(os.Args[1], os.Args[2:]))
	case "get":
		os.Exit(runGet(os.Args[2:]))
	case "version", "--version", "-v":
		fmt.Println("mmkv-cli", version)
	case "help", "--help", "-h":
		usage()
	default:
		if strings.HasPrefix(os.Args[1], "-") {
			fmt.Fprintln(os.Stderr, "error: put the subcommand first, e.g. `mmkv-cli dump --json file`")
		} else {
			// Treat `mmkv-cli <file>` as `dump <file>`.
			os.Exit(runDump("dump", os.Args[1:]))
		}
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `mmkv-cli - read-only Tencent MMKV store inspector

Usage:
  mmkv-cli dump [flags] <file>        Show key/value pairs (default command)
  mmkv-cli ls   [flags] <file>        List keys
  mmkv-cli get  [flags] <file> <key>  Print one value
  mmkv-cli version

Flags:
  --json      JSON output
  --all       Include every record in file order (history and deletions)
  --key K     AES key for encrypted stores (UTF-8)
  --aes256    Store uses AES-256 (MMKV default is AES-128)
  --recover   Recover entries when the recorded region size is 0
  -h, --help  Show help`)
}

type commonFlags struct {
	json    bool
	all     bool
	key     string
	aes256  bool
	recover bool
}

func addCommon(fs *flag.FlagSet, c *commonFlags) {
	fs.BoolVar(&c.json, "json", false, "JSON output")
	fs.BoolVar(&c.all, "all", false, "include history and deleted records")
	fs.StringVar(&c.key, "key", "", "AES key for encrypted stores")
	fs.BoolVar(&c.aes256, "aes256", false, "use AES-256")
	fs.BoolVar(&c.recover, "recover", false, "recover records from a store with size 0")
}

func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

func load(path string, c commonFlags) (*mmkv.Store, error) {
	return mmkv.ReadFile(path, mmkv.Options{Key: c.key, AES256: c.aes256, Recover: c.recover})
}

func runDump(cmd string, args []string) int {
	c := commonFlags{}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	addCommon(fs, &c)
	rest, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(rest) != 1 {
		fmt.Fprintf(os.Stderr, "usage: mmkv-cli %s [flags] <file>\n", cmd)
		return 2
	}
	store, err := load(rest[0], c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	rows := store.Items
	if c.all {
		rows = store.History
	}
	if cmd == "ls" || cmd == "list" {
		keys := make([]string, 0, len(rows))
		for _, entry := range rows {
			keys = append(keys, entry.Key)
		}
		if c.json {
			writeJSON(keys)
			return 0
		}
		for _, entry := range rows {
			fmt.Println(entry.Key)
		}
		return 0
	}
	if c.json {
		writeJSON(store)
		return 0
	}
	if len(rows) == 0 {
		fmt.Println("(empty store)")
		return 0
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "KEY\tTYPE\tVALUE")
	for _, entry := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\n", sanitize(entry.Key), entry.Type, preview(entry))
	}
	_ = w.Flush()
	if store.Encrypted {
		fmt.Fprintln(os.Stderr, "# decrypted with supplied key")
	}
	return 0
}

func runGet(args []string) int {
	c := commonFlags{}
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	addCommon(fs, &c)
	rest, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(rest) != 2 {
		fmt.Fprintln(os.Stderr, "usage: mmkv-cli get [flags] <file> <key>")
		return 2
	}
	store, err := load(rest[0], c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	for _, entry := range store.Items {
		if entry.Key == rest[1] {
			if c.json {
				writeJSON(entry)
				return 0
			}
			switch v := entry.Value.(type) {
			case string:
				fmt.Println(v)
			default:
				fmt.Println(v)
			}
			return 0
		}
	}
	fmt.Fprintf(os.Stderr, "error: key not found: %s\n", rest[1])
	return 1
}

func preview(entry mmkv.Entry) string {
	if entry.Deleted {
		return "(deleted)"
	}
	text := fmt.Sprint(entry.Value)
	text = strings.ReplaceAll(text, "\n", "\\n")
	text = strings.ReplaceAll(text, "\r", "\\r")
	text = strings.ReplaceAll(text, "\t", "\\t")
	if len(text) > 120 {
		text = text[:117] + "..."
	}
	return text
}

func sanitize(s string) string {
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\r", "\\r")
	s = strings.ReplaceAll(s, "\t", "\\t")
	return s
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// wardn-onboard provisions browser applications using the same SDK as the
// service. Administrative credentials are kept out of service configuration.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/saker-ai/saker-common/wardn"
	"github.com/saker-ai/saker-common/wardn/onboard"
)

const maxFile = 64 << 10

func readFile(path string, private bool) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || private && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("input must be a regular file; private inputs must have mode 0600 or stricter")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errors.New("cannot open input file")
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !os.SameFile(info, st) || private && st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("input file changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, maxFile+1))
	if e != nil || len(b) > maxFile {
		return nil, errors.New("input file too large or unreadable")
	}
	return b, nil
}

func decode(b []byte, v any, strict bool) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if strict {
		d.DisallowUnknownFields()
	}
	if e := d.Decode(v); e != nil {
		return errors.New("invalid JSON configuration")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON configuration")
	}
	return nil
}

type runtimeFile struct {
	Issuer, DiscoveryURL, ClientID, ClientSecret, RedirectURL, Organization, Region string
}

func asRuntime(c wardn.Config) runtimeFile {
	return runtimeFile{c.Issuer, c.DiscoveryURL, c.ClientID, c.ClientSecret, c.RedirectURL, c.Organization, c.Region}
}
func (f runtimeFile) config() wardn.Config {
	return wardn.Config{Issuer: f.Issuer, DiscoveryURL: f.DiscoveryURL, ClientID: f.ClientID, ClientSecret: f.ClientSecret, RedirectURL: f.RedirectURL, Organization: f.Organization, Region: f.Region}
}

func checkOutput(path string) error {
	parent, e := os.Stat(filepath.Dir(path))
	if e != nil || !parent.IsDir() || parent.Mode().Perm()&0077 != 0 {
		return errors.New("config output parent must be a private directory (0700)")
	}
	if _, e = os.Lstat(path); !os.IsNotExist(e) {
		return errors.New("config output already exists or cannot be checked")
	}
	return nil
}
func writeConfig(path string, c wardn.Config) error {
	if e := checkOutput(path); e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errors.New("cannot create private config output")
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if e = json.NewEncoder(f).Encode(asRuntime(c)); e != nil {
		return errors.New("cannot write private config")
	}
	if e = f.Sync(); e != nil {
		return errors.New("cannot sync private config")
	}
	if e = f.Close(); e != nil {
		return errors.New("cannot close private config")
	}
	ok = true
	return nil
}
func run(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("wardn-onboard", flag.ContinueOnError)
	f.SetOutput(stderr)
	specPath := f.String("spec", "", "public JSON application spec (required)")
	runtimePath := f.String("runtime-config", "", "private existing SDK config; anonymous read-only preflight")
	admin := f.String("admin-user", "admin", "Wardn operator username")
	passwordFile := f.String("admin-password-file", "", "private operator password file (0600)")
	apply := f.Bool("apply", false, "create a missing application; existing applications are checked")
	repair := f.Bool("repair-provider-origin", false, "with apply, repair only empty or regional provider origin")
	output := f.String("config-out", "", "write SDK config to a NEW private file; no overwrite")
	if e := f.Parse(args); e != nil {
		return e
	}
	if *specPath == "" || f.NArg() != 0 {
		return errors.New("--spec required; no positional arguments")
	}
	if *repair && !*apply {
		return errors.New("--repair-provider-origin requires --apply")
	}
	if *output != "" {
		if e := checkOutput(*output); e != nil {
			return e
		}
	}
	raw, e := readFile(*specPath, false)
	if e != nil {
		return e
	}
	var spec onboard.Spec
	if e = decode(raw, &spec, true); e != nil {
		return e
	}
	spec, e = spec.Normalize()
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if *runtimePath != "" {
		if *apply || *repair || *passwordFile != "" || *output != "" {
			return errors.New("--runtime-config is anonymous and read-only")
		}
		raw, e = readFile(*runtimePath, true)
		if e != nil {
			return e
		}
		var cfg runtimeFile
		if e = decode(raw, &cfg, false); e != nil {
			return e
		}
		r, e := onboard.CheckRuntime(ctx, spec, cfg.config())
		if e != nil {
			return e
		}
		return json.NewEncoder(stdout).Encode(r)
	}
	if *passwordFile == "" {
		return errors.New("--admin-password-file required for operator check or apply")
	}
	if *apply && *output == "" && !*repair {
		return errors.New("--apply requires --config-out so initial credentials are saved")
	}
	raw, e = readFile(*passwordFile, true)
	if e != nil {
		return e
	}
	pass := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if pass == "" {
		return errors.New("empty operator password")
	}
	result, e := onboard.Run(ctx, spec, onboard.Operator{Username: *admin, Password: pass}, onboard.Options{Apply: *apply, RepairProviderOrigin: *repair})
	if e != nil {
		if result.Report.Outcome == "created" || result.Report.Outcome == "repaired" {
			fmt.Fprintln(stderr, "Wardn write occurred; inspect or rerun read-only check before retrying")
		}
		return e
	}
	if *output != "" {
		if e = writeConfig(*output, result.Config); e != nil {
			return e
		}
	}
	return json.NewEncoder(stdout).Encode(result.Report)
}
func main() {
	if e := run(os.Args[1:], os.Stdout, os.Stderr); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

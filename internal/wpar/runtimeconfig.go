//go:build unix

/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package wpar

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"syscall"

	runtimeoptions "github.com/containerd/containerd/api/types/runtimeoptions/v1"
	"github.com/containerd/typeurl/v2"
	"github.com/pelletier/go-toml/v2"
)

// Mode selects how the shim runs a container.
type Mode string

const (
	// ModeWPAR runs each container in its own system WPAR. It is the default
	// when no runtime configuration is given.
	ModeWPAR Mode = "wpar"
	// ModeHost runs the container as a process tree in the global
	// environment, chrooted into its image. See hostspec.go for what is and
	// is not enforced.
	ModeHost Mode = "host"
)

// NetworkNone is the value of RuntimeConfig.Network.
const NetworkNone = "none"

// RuntimeConfig is the per-runtime-handler configuration. It reaches the shim
// through runtimeoptions.Options.ConfigPath, which comes from containerd's
// configuration (CRI: runtimes.<handler>.options.ConfigPath; ctr:
// --runtime-config-path) and never from the pod. The file must therefore be
// owned by root and not writable by anyone else.
//
// Example (/etc/containerd/aix/aix-host.toml):
//
//	mode = "host"
//	privileged = false
type RuntimeConfig struct {
	Mode Mode `toml:"mode"`
	// Privileged allows host-mode containers to run as uid 0 or with gid 0
	// (the AIX "system" group) and leaves them every privilege root has.
	// Admission must restrict which pods can use a privileged handler.
	Privileged bool `toml:"privileged"`
	// Network says what network the containers of a WPAR handler have. The
	// only value is "none": a WPAR has a loopback interface of its own, and
	// nothing else. Every Kubernetes pod on AIX asks for the network of the
	// node, so without this setting, which accepts that it does not get it,
	// a WPAR handler refuses pods.
	Network string `toml:"network"`
}

// DefaultRuntimeConfig is used when the task has no runtime options.
func DefaultRuntimeConfig() RuntimeConfig {
	return RuntimeConfig{Mode: ModeWPAR}
}

// LoadRuntimeConfig decodes the task's runtime options. A nil or empty value
// yields DefaultRuntimeConfig. Any other options type, an unreadable or
// insecure file, unknown keys, or an invalid combination is an error: the
// mode decides the isolation a container gets, so it must not be guessed.
func LoadRuntimeConfig(opts typeurl.Any) (RuntimeConfig, error) {
	if opts == nil || len(opts.GetValue()) == 0 && opts.GetTypeUrl() == "" {
		return DefaultRuntimeConfig(), nil
	}
	v, err := typeurl.UnmarshalAny(opts)
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("decode runtime options: %w", err)
	}
	ro, ok := v.(*runtimeoptions.Options)
	if !ok {
		return RuntimeConfig{}, fmt.Errorf("unsupported runtime options type %T (want runtimeoptions.v1.Options)", v)
	}

	var data []byte
	switch {
	case ro.ConfigPath != "" && len(ro.ConfigBody) > 0:
		return RuntimeConfig{}, fmt.Errorf("runtime options set both ConfigPath and ConfigBody")
	case ro.ConfigPath != "":
		if data, err = readTrustedFile(ro.ConfigPath); err != nil {
			return RuntimeConfig{}, err
		}
	case len(ro.ConfigBody) > 0:
		// ConfigBody is filled in by containerd from its own configuration,
		// so it is as trusted as the file would be.
		data = ro.ConfigBody
	default:
		return DefaultRuntimeConfig(), nil
	}
	return ParseRuntimeConfig(data)
}

// ParseRuntimeConfig parses and validates a TOML runtime configuration.
func ParseRuntimeConfig(data []byte) (RuntimeConfig, error) {
	cfg := DefaultRuntimeConfig()
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		var strict *toml.StrictMissingError
		if errors.As(err, &strict) {
			// The plain error does not name the key; the report does.
			return RuntimeConfig{}, fmt.Errorf("parse runtime config: unknown key:\n%s", strict.String())
		}
		return RuntimeConfig{}, fmt.Errorf("parse runtime config: %w", err)
	}
	switch cfg.Mode {
	case ModeWPAR:
		if cfg.Privileged {
			return RuntimeConfig{}, fmt.Errorf("privileged is only valid with mode = %q", ModeHost)
		}
		if cfg.Network != "" && cfg.Network != NetworkNone {
			return RuntimeConfig{}, fmt.Errorf("unknown network %q (want %q or nothing)", cfg.Network, NetworkNone)
		}
	case ModeHost:
		if cfg.Network != "" {
			return RuntimeConfig{}, fmt.Errorf("network is only valid with mode = %q; host mode uses the network of the node", ModeWPAR)
		}
	default:
		return RuntimeConfig{}, fmt.Errorf("unknown mode %q (want %q or %q)", cfg.Mode, ModeWPAR, ModeHost)
	}
	return cfg, nil
}

// readTrustedFile reads a configuration file only if it is a regular file
// owned by root and not writable by group or others.
func readTrustedFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open runtime config: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat runtime config: %w", err)
	}
	if err := checkTrustedFileInfo(fi); err != nil {
		return nil, fmt.Errorf("runtime config %s: %w", path, err)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, fmt.Errorf("read runtime config: %w", err)
	}
	return buf.Bytes(), nil
}

// trustedOwnerUID is the uid a runtime config file must be owned by. It is a
// variable only so tests can run as an ordinary user.
var trustedOwnerUID uint32 = 0

func checkTrustedFileInfo(fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("writable by group or others (mode %v)", fi.Mode().Perm())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot determine file owner")
	}
	if st.Uid != trustedOwnerUID {
		return fmt.Errorf("owned by uid %d, want %d", st.Uid, trustedOwnerUID)
	}
	return nil
}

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
	"os"
	"path/filepath"
	"strings"
	"testing"

	runtimeoptions "github.com/containerd/containerd/api/types/runtimeoptions/v1"
	"github.com/containerd/typeurl/v2"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestParseRuntimeConfig(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     RuntimeConfig
		wantErr  string
	}{
		{name: "empty is wpar", in: "", want: RuntimeConfig{Mode: ModeWPAR}},
		{name: "host", in: `mode = "host"`, want: RuntimeConfig{Mode: ModeHost}},
		{name: "host privileged", in: "mode = \"host\"\nprivileged = true", want: RuntimeConfig{Mode: ModeHost, Privileged: true}},
		{name: "privileged wpar", in: "privileged = true", wantErr: "only valid with mode"},
		{name: "wpar without a network", in: `network = "none"`, want: RuntimeConfig{Mode: ModeWPAR, Network: NetworkNone}},
		{name: "unknown network", in: `network = "host"`, wantErr: "unknown network"},
		{name: "host with a network", in: "mode = \"host\"\nnetwork = \"none\"", wantErr: "only valid with mode"},
		{name: "unknown mode", in: `mode = "app"`, wantErr: "unknown mode"},
		{name: "unknown key", in: "mode = \"host\"\nprivilegd = true", wantErr: "privilegd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseRuntimeConfig([]byte(tc.in))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v (cfg %+v)", tc.wantErr, err, got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func marshalOptions(t *testing.T, o *runtimeoptions.Options) typeurl.Any {
	t.Helper()
	a, err := typeurl.MarshalAnyToProto(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestLoadRuntimeConfig(t *testing.T) {
	// Trust files owned by whoever runs the test.
	saved := trustedOwnerUID
	trustedOwnerUID = uint32(os.Getuid())
	t.Cleanup(func() { trustedOwnerUID = saved })

	dir := t.TempDir()
	good := filepath.Join(dir, "host.toml")
	if err := os.WriteFile(good, []byte(`mode = "host"`), 0o644); err != nil {
		t.Fatal(err)
	}
	writable := filepath.Join(dir, "writable.toml")
	if err := os.WriteFile(writable, []byte(`mode = "host"`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o666); err != nil {
		t.Fatal(err)
	}

	t.Run("nil options", func(t *testing.T) {
		cfg, err := LoadRuntimeConfig(nil)
		if err != nil || cfg.Mode != ModeWPAR {
			t.Fatalf("got %+v, %v", cfg, err)
		}
	})
	t.Run("nil anypb", func(t *testing.T) {
		var a *anypb.Any
		cfg, err := LoadRuntimeConfig(a)
		if err != nil || cfg.Mode != ModeWPAR {
			t.Fatalf("got %+v, %v", cfg, err)
		}
	})
	t.Run("config path", func(t *testing.T) {
		cfg, err := LoadRuntimeConfig(marshalOptions(t, &runtimeoptions.Options{ConfigPath: good}))
		if err != nil || cfg.Mode != ModeHost {
			t.Fatalf("got %+v, %v", cfg, err)
		}
	})
	t.Run("config body", func(t *testing.T) {
		cfg, err := LoadRuntimeConfig(marshalOptions(t, &runtimeoptions.Options{ConfigBody: []byte(`mode = "host"`)}))
		if err != nil || cfg.Mode != ModeHost {
			t.Fatalf("got %+v, %v", cfg, err)
		}
	})
	t.Run("empty options", func(t *testing.T) {
		cfg, err := LoadRuntimeConfig(marshalOptions(t, &runtimeoptions.Options{}))
		if err != nil || cfg.Mode != ModeWPAR {
			t.Fatalf("got %+v, %v", cfg, err)
		}
	})
	t.Run("group or world writable file", func(t *testing.T) {
		_, err := LoadRuntimeConfig(marshalOptions(t, &runtimeoptions.Options{ConfigPath: writable}))
		if err == nil || !strings.Contains(err.Error(), "writable") {
			t.Fatalf("want writable error, got %v", err)
		}
	})
	t.Run("wrong owner", func(t *testing.T) {
		trustedOwnerUID = uint32(os.Getuid()) + 1
		defer func() { trustedOwnerUID = uint32(os.Getuid()) }()
		_, err := LoadRuntimeConfig(marshalOptions(t, &runtimeoptions.Options{ConfigPath: good}))
		if err == nil || !strings.Contains(err.Error(), "owned by") {
			t.Fatalf("want owner error, got %v", err)
		}
	})
	t.Run("both path and body", func(t *testing.T) {
		_, err := LoadRuntimeConfig(marshalOptions(t, &runtimeoptions.Options{ConfigPath: good, ConfigBody: []byte("x")}))
		if err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("other options type", func(t *testing.T) {
		a, err := anypb.New(&anypb.Any{TypeUrl: "x"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRuntimeConfig(a); err == nil {
			t.Fatal("want error for a foreign options type")
		}
	})
}

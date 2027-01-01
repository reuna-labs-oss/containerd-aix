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
	"errors"
	"os"
	"path/filepath"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

var (
	hostCfg       = RuntimeConfig{Mode: ModeHost}
	privHostCfg   = RuntimeConfig{Mode: ModeHost, Privileged: true}
	testHostname  = "node1"
	nonRootUser   = specs.User{UID: 1000680000, GID: 1000680000}
	bindVolume    = specs.Mount{Type: "bind", Source: "/var/lib/kubelet/pods/x/volumes/v", Destination: "/data", Options: []string{"rbind", "rw"}}
	hostsFileBind = specs.Mount{Source: "/var/lib/containerd/sandbox/hosts", Destination: "/etc/hosts", Options: []string{"bind", "ro"}}
)

func baseSpec() *specs.Spec {
	return &specs.Spec{
		Version: specs.Version,
		Root:    &specs.Root{Path: "rootfs"},
		Process: &specs.Process{Args: []string{"/bin/app"}, Cwd: "/", User: nonRootUser},
	}
}

func TestPlanHostAccepts(t *testing.T) {
	s := baseSpec()
	termLog := specs.Mount{Type: "bind", Source: "/var/lib/kubelet/pods/x/containers/c/1", Destination: "/dev/termination-log", Options: []string{"rw"}}
	usrlike := specs.Mount{Type: "bind", Source: "/srv", Destination: "/usrdata", Options: []string{"ro"}}
	s.Mounts = []specs.Mount{bindVolume, hostsFileBind, termLog, usrlike}
	s.Hostname = testHostname
	s.Process.User.AdditionalGids = []uint32{1000}
	p, err := PlanHost(s, hostCfg, testHostname)
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != nonRootUser.UID || p.GID != nonRootUser.GID || len(p.AdditionalGids) != 1 {
		t.Fatalf("identity not carried: %+v", p)
	}
	if !p.NoSetuid || !p.NoDevices {
		t.Fatalf("unprivileged plan must be nosuid,nodev: %+v", p)
	}
	if len(p.Mounts) != 4 {
		t.Fatalf("want 4 mounts, got %d", len(p.Mounts))
	}
	for _, m := range p.Mounts {
		if !m.NoSuid || !m.NoDev {
			t.Fatalf("unprivileged mounts must be nosuid,nodev: %+v", m)
		}
	}
	if p.Mounts[0].ReadOnly || !p.Mounts[1].ReadOnly {
		t.Fatalf("ro/rw not carried: %+v", p.Mounts)
	}
}

func TestPlanHostPrivileged(t *testing.T) {
	s := baseSpec()
	s.Process.User = specs.User{}
	s.Mounts = []specs.Mount{bindVolume}
	p, err := PlanHost(s, privHostCfg, testHostname)
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != 0 || p.NoSetuid || p.NoDevices || p.Mounts[0].NoSuid || p.Mounts[0].NoDev {
		t.Fatalf("privileged plan should run as root without forced nosuid/nodev: %+v", p)
	}

	s.Process.NoNewPrivileges = true
	p, err = PlanHost(s, privHostCfg, testHostname)
	if err != nil {
		t.Fatal(err)
	}
	if !p.NoSetuid || !p.Mounts[0].NoSuid {
		t.Fatalf("noNewPrivileges must imply nosuid: %+v", p)
	}
}

func TestPlanHostSandboxRunsAsNobody(t *testing.T) {
	s := baseSpec()
	s.Process.User = specs.User{}
	s.Annotations = map[string]string{criContainerTypeAnnotation: criContainerTypeSandbox}
	p, err := PlanHost(s, hostCfg, testHostname)
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != aixNobody || p.GID != aixNobody {
		t.Fatalf("sandbox should run as nobody, got %d:%d", p.UID, p.GID)
	}

	// The exception is for the pause container only.
	s.Annotations[criContainerTypeAnnotation] = "container"
	if _, err := PlanHost(s, hostCfg, testHostname); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("a root workload container must be refused, got %v", err)
	}
}

func TestPlanHostRefuses(t *testing.T) {
	zero := uint32(0)
	adj := 5
	for _, tc := range []struct {
		name   string
		cfg    RuntimeConfig
		mutate func(*specs.Spec)
	}{
		{"uid 0", hostCfg, func(s *specs.Spec) { s.Process.User.UID = 0 }},
		{"gid 0", hostCfg, func(s *specs.Spec) { s.Process.User.GID = 0 }},
		{"supplementary gid 0", hostCfg, func(s *specs.Spec) { s.Process.User.AdditionalGids = []uint32{5, 0} }},
		{"linux section", hostCfg, func(s *specs.Spec) { s.Linux = &specs.Linux{CgroupsPath: "/x"} }},
		{"linux section privileged", privHostCfg, func(s *specs.Spec) { s.Linux = &specs.Linux{CgroupsPath: "/x"} }},
		{"solaris section", hostCfg, func(s *specs.Spec) { s.Solaris = &specs.Solaris{} }},
		{"terminal", hostCfg, func(s *specs.Spec) { s.Process.Terminal = true }},
		{"umask", hostCfg, func(s *specs.Spec) { s.Process.User.Umask = &zero }},
		{"rlimits", hostCfg, func(s *specs.Spec) { s.Process.Rlimits = []specs.POSIXRlimit{{Type: "RLIMIT_NOFILE"}} }},
		{"oom score", hostCfg, func(s *specs.Spec) { s.Process.OOMScoreAdj = &adj }},
		{"granting capabilities", hostCfg, func(s *specs.Spec) {
			s.Process.Capabilities = &specs.LinuxCapabilities{Effective: []string{"CAP_NET_BIND_SERVICE"}}
		}},
		{"capabilities when privileged", privHostCfg, func(s *specs.Spec) {
			s.Process.Capabilities = &specs.LinuxCapabilities{Bounding: []string{"CAP_CHOWN"}}
		}},
		{"other hostname", hostCfg, func(s *specs.Spec) { s.Hostname = "pod-a" }},
		{"domainname", hostCfg, func(s *specs.Spec) { s.Domainname = "example" }},
		{"hooks", hostCfg, func(s *specs.Spec) { s.Hooks = &specs.Hooks{Poststart: []specs.Hook{{Path: "/x"}}} }},
		{"tmpfs mount", hostCfg, func(s *specs.Spec) {
			s.Mounts = []specs.Mount{{Type: "tmpfs", Source: "tmpfs", Destination: "/tmp"}}
		}},
		{"proc mount", hostCfg, func(s *specs.Spec) {
			s.Mounts = []specs.Mount{{Type: "proc", Source: "proc", Destination: "/proc"}}
		}},
		{"shared propagation", hostCfg, func(s *specs.Spec) {
			s.Mounts = []specs.Mount{{Type: "bind", Source: "/a", Destination: "/b", Options: []string{"rbind", "rshared"}}}
		}},
		{"unknown option", hostCfg, func(s *specs.Spec) {
			s.Mounts = []specs.Mount{{Type: "bind", Source: "/a", Destination: "/b", Options: []string{"size=1g"}}}
		}},
		{"mount over root", hostCfg, func(s *specs.Spec) {
			s.Mounts = []specs.Mount{{Type: "bind", Source: "/a", Destination: "/"}}
		}},
		{"mount over /dev", hostCfg, func(s *specs.Spec) {
			s.Mounts = []specs.Mount{{Type: "bind", Source: "/a", Destination: "/dev"}}
		}},
		{"mount below host /usr", privHostCfg, func(s *specs.Spec) {
			s.Mounts = []specs.Mount{{Type: "bind", Source: "/a", Destination: "/usr/local/data"}}
		}},
		{"mount at /proc", hostCfg, func(s *specs.Spec) {
			s.Mounts = []specs.Mount{{Type: "bind", Source: "/a", Destination: "/proc/"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := baseSpec()
			tc.mutate(s)
			if _, err := PlanHost(s, tc.cfg, testHostname); !errors.Is(err, ErrUnsupported) {
				t.Fatalf("want ErrUnsupported, got %v", err)
			}
		})
	}
}

func TestPlanHostDropOnlyCapabilitiesAccepted(t *testing.T) {
	// Dropping everything is what Kubernetes "restricted" pods ask for; a
	// non-root process already holds nothing, so it is satisfied.
	s := baseSpec()
	s.Process.Capabilities = &specs.LinuxCapabilities{}
	if _, err := PlanHost(s, hostCfg, testHostname); err != nil {
		t.Fatal(err)
	}
}

func TestPlanHostInvalid(t *testing.T) {
	for name, mutate := range map[string]func(*specs.Spec){
		"no args":           func(s *specs.Spec) { s.Process.Args = nil },
		"relative cwd":      func(s *specs.Spec) { s.Process.Cwd = "app" },
		"relative source":   func(s *specs.Spec) { s.Mounts = []specs.Mount{{Type: "bind", Source: "a", Destination: "/b"}} },
		"relative dest":     func(s *specs.Spec) { s.Mounts = []specs.Mount{{Type: "bind", Source: "/a", Destination: "b"}} },
		"nil process":       func(s *specs.Spec) { s.Process = nil },
		"wrong mode config": nil,
	} {
		t.Run(name, func(t *testing.T) {
			s := baseSpec()
			cfg := hostCfg
			if mutate == nil {
				cfg = RuntimeConfig{Mode: ModeWPAR}
			} else {
				mutate(s)
			}
			if _, err := PlanHost(s, cfg, testHostname); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestResolveInRoot(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	must(os.MkdirAll(filepath.Join(root, "var/lib"), 0o755))
	// Escapes that must stay inside root.
	must(os.Symlink("../../../../../../etc", filepath.Join(root, "up")))
	must(os.Symlink("/etc", filepath.Join(root, "abs")))
	must(os.Symlink("var/lib", filepath.Join(root, "rel")))
	must(os.Symlink("loop2", filepath.Join(root, "loop1")))
	must(os.Symlink("loop1", filepath.Join(root, "loop2")))

	for _, tc := range []struct{ in, want string }{
		{"/data", "/data"},
		{"/etc/hosts", "/etc/hosts"},
		{"/../../etc", "/etc"},
		{"/up/passwd", "/etc/passwd"},
		{"/abs/passwd", "/etc/passwd"},
		{"/rel/x", "/var/lib/x"},
		{"/missing/a/b", "/missing/a/b"},
		// A ".." after a missing component must not skip resolving a link.
		{"/missing/../abs/passwd", "/etc/passwd"},
		{"/missing/../../../up/x", "/etc/x"},
	} {
		got, err := resolveInRoot(root, tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if want := filepath.Join(root, tc.want); got != want {
			t.Errorf("%s: got %s, want %s", tc.in, got, want)
		}
	}
	if _, err := resolveInRoot(root, "/loop1/x"); err == nil {
		t.Error("symlink loop: want error")
	}
}

func TestLookPathInRoot(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"bin", "opt/app/bin", "data"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(root, p), []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("bin/sh", 0o755)
	write("opt/app/bin/app", 0o755)
	write("data/notexec", 0o644)
	// A symlink that would point at the host's /bin/sh must resolve in root.
	if err := os.Symlink("/bin/sh", filepath.Join(root, "opt/app/bin/shlink")); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		argv0, cwd, want string
		env              []string
	}{
		{argv0: "sh", want: "/bin/sh"},
		{argv0: "app", env: []string{"PATH=/bin", "PATH=/opt/app/bin"}, want: "/opt/app/bin/app"},
		{argv0: "/opt/app/bin/app", want: "/opt/app/bin/app"},
		{argv0: "./app", cwd: "/opt/app/bin", want: "/opt/app/bin/app"},
		{argv0: "shlink", env: []string{"PATH=/opt/app/bin"}, want: "/opt/app/bin/shlink"},
	} {
		cwd := tc.cwd
		if cwd == "" {
			cwd = "/"
		}
		got, err := lookPathInRoot(root, tc.argv0, tc.env, cwd)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q, %v; want %q", tc.argv0, got, err, tc.want)
		}
	}
	for _, argv0 := range []string{"app", "/data/notexec", "missing", "/data"} {
		if got, err := lookPathInRoot(root, argv0, nil, "/"); err == nil {
			t.Errorf("%s: want error, got %q", argv0, got)
		}
	}
}

func TestCheckPrivilegeRequest(t *testing.T) {
	hostCfg := RuntimeConfig{Mode: ModeHost}
	hostPriv := RuntimeConfig{Mode: ModeHost, Privileged: true}
	wparCfg := RuntimeConfig{Mode: ModeWPAR}
	withAnn := func(v string) *specs.Spec {
		return &specs.Spec{Annotations: map[string]string{criPrivilegedAnnotation: v}}
	}
	for _, tc := range []struct {
		name string
		spec *specs.Spec
		cfg  RuntimeConfig
		ok   bool
	}{
		{"absent host", &specs.Spec{}, hostCfg, true},
		{"absent wpar", &specs.Spec{}, wparCfg, true},
		{"false host", withAnn("false"), hostCfg, true},
		{"false wpar", withAnn("false"), wparCfg, true},
		{"true privileged host", withAnn("true"), hostPriv, true},
		{"true unprivileged host", withAnn("true"), hostCfg, false},
		{"true wpar", withAnn("true"), wparCfg, false},
		{"garbage", withAnn("yes"), hostPriv, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckPrivilegeRequest(tc.spec, tc.cfg)
			if tc.ok {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrPrivilegeNotGranted) {
				t.Fatalf("want ErrPrivilegeNotGranted, got %v", err)
			}
		})
	}
}

func TestPlanHostRefusesUngrantedPrivilege(t *testing.T) {
	spec := &specs.Spec{
		Process:     &specs.Process{Args: []string{"/bin/true"}, User: specs.User{UID: 1000, GID: 1000}},
		Root:        &specs.Root{Path: "rootfs"},
		Annotations: map[string]string{criPrivilegedAnnotation: "true"},
	}
	_, err := PlanHost(spec, RuntimeConfig{Mode: ModeHost}, "node")
	if !errors.Is(err, ErrUnsupported) || !errors.Is(err, ErrPrivilegeNotGranted) {
		t.Fatalf("want both sentinels, got %v", err)
	}
	if _, err := PlanHost(spec, RuntimeConfig{Mode: ModeHost, Privileged: true}, "node"); err != nil {
		t.Fatalf("privileged handler: %v", err)
	}
}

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
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

var wparCfg = RuntimeConfig{Mode: ModeWPAR}

func ptr[T any](v T) *T { return &v }

func withResources(r *specs.LinuxResources) *specs.Spec {
	s := baseSpec()
	s.Linux = &specs.Linux{Resources: r}
	return s
}

func TestPlanWPARAccepts(t *testing.T) {
	s := baseSpec()
	s.Hostname = "pod-1.example"
	s.Mounts = []specs.Mount{bindVolume, hostsFileBind, {
		Type: "bind", Source: "/var/lib/kubelet/pods/x/volumes/kubernetes.io~secret/s", Destination: "/dev/termination-log", Options: []string{"ro"},
	}}
	s.Process.NoNewPrivileges = true
	s.Process.Capabilities = &specs.LinuxCapabilities{}
	s.Linux = &specs.Linux{Resources: &specs.LinuxResources{
		CPU:    &specs.LinuxCPU{Shares: ptr(uint64(512)), Quota: ptr(int64(150000)), Period: ptr(uint64(100000))},
		Memory: &specs.LinuxMemory{Limit: ptr(int64(100 << 20))},
		Pids:   &specs.LinuxPids{Limit: ptr(int64(50))},
	}}
	p, err := PlanWPAR(s, wparCfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.Hostname != "pod-1.example" || !p.NoSetuid || len(p.Mounts) != 3 {
		t.Fatalf("plan: %+v", p)
	}
	for _, m := range p.Mounts {
		if !m.NoSuid || !m.NoDev {
			t.Errorf("noNewPrivileges must imply nosuid, and volumes have no devices: %+v", m)
		}
	}
	want := []string{"active=yes", "shares_CPU=512", "CPU=0%-38%,38%", "totalVirtMem=356MB", "totalProcesses=90"}
	if got := p.Limits.wparAttributes(4); !slices.Equal(got, want) {
		t.Errorf("attributes %v, want %v", got, want)
	}
}

func TestPlanWPARResolvConf(t *testing.T) {
	s := baseSpec()
	s.Mounts = []specs.Mount{hostsFileBind, {Type: "bind", Source: "/var/lib/containerd/x/resolv.conf", Destination: "/etc/resolv.conf"}}
	p, err := PlanWPAR(s, wparCfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Mounts) != 1 || p.Mounts[0].Destination != hostsFileBind.Destination {
		t.Errorf("a WPAR without network got the name servers of the pod: %+v", p.Mounts)
	}
}

func TestPlanWPARRefuses(t *testing.T) {
	mount := func(src, dst string, opts ...string) func(*specs.Spec) {
		return func(s *specs.Spec) {
			s.Mounts = []specs.Mount{{Type: "bind", Source: src, Destination: dst, Options: opts}}
		}
	}
	for name, change := range map[string]func(*specs.Spec){
		"read-only root": func(s *specs.Spec) { s.Root.Readonly = true },
		"terminal":       func(s *specs.Spec) { s.Process.Terminal = true },
		"rlimits":        func(s *specs.Spec) { s.Process.Rlimits = []specs.POSIXRlimit{{Type: "RLIMIT_NOFILE"}} },
		"hooks":          func(s *specs.Spec) { s.Hooks = &specs.Hooks{Poststop: []specs.Hook{{Path: "/x"}}} },
		"domainname":     func(s *specs.Spec) { s.Domainname = "x" },
		"namespaces":     func(s *specs.Spec) { s.Linux = &specs.Linux{Namespaces: []specs.LinuxNamespace{{Type: "pid"}}} },
		"cpuset": func(s *specs.Spec) {
			s.Linux = withResources(&specs.LinuxResources{CPU: &specs.LinuxCPU{Cpus: "0"}}).Linux
		},
		"device rules": func(s *specs.Spec) {
			s.Linux = withResources(&specs.LinuxResources{Devices: []specs.LinuxDeviceCgroup{{}}}).Linux
		},
		"root without cap": func(s *specs.Spec) {
			s.Process.User = specs.User{}
			s.Process.Capabilities = &specs.LinuxCapabilities{}
		},
		"host network":    func(s *specs.Spec) { s.Annotations = map[string]string{criHostNamespacesAnnotation: "network"} },
		"host pid":        func(s *specs.Spec) { s.Annotations = map[string]string{criHostNamespacesAnnotation: "pid"} },
		"mount on /usr":   mount("/srv", "/usr/local"),
		"mount on /":      mount("/srv", "/"),
		"mount on io dir": mount("/srv", wparIODir+"/x"),
		"tmpfs":           func(s *specs.Spec) { s.Mounts = []specs.Mount{{Type: "tmpfs", Source: "tmpfs", Destination: "/tmp"}} },
		"noexec":          mount("/srv", "/data", "noexec"),
		"newline in path": mount("/srv\n/etc/passwd:", "/data"),
		"colon in path":   mount("/srv", "/da:ta"),
	} {
		t.Run(name, func(t *testing.T) {
			s := baseSpec()
			change(s)
			if _, err := PlanWPAR(s, wparCfg); !errors.Is(err, ErrUnsupported) {
				t.Fatalf("want ErrUnsupported, got %v", err)
			}
		})
	}
	s := baseSpec()
	s.Annotations = map[string]string{criPrivilegedAnnotation: "true"}
	if _, err := PlanWPAR(s, wparCfg); !errors.Is(err, ErrPrivilegeNotGranted) {
		t.Errorf("privileged: %v", err)
	}
	s = baseSpec()
	s.Hostname = "a b"
	if _, err := PlanWPAR(s, wparCfg); err == nil {
		t.Error("an invalid hostname was accepted")
	}
}

func TestPlanWPARNetworkNone(t *testing.T) {
	cfg := RuntimeConfig{Mode: ModeWPAR, Network: NetworkNone}
	s := baseSpec()
	s.Annotations = map[string]string{criHostNamespacesAnnotation: "network"}
	if _, err := PlanWPAR(s, cfg); err != nil {
		t.Error(err)
	}
	s.Annotations[criHostNamespacesAnnotation] = "network,ipc"
	if _, err := PlanWPAR(s, cfg); !errors.Is(err, ErrUnsupported) {
		t.Errorf("host ipc: %v", err)
	}
}

func TestPlanWPARExec(t *testing.T) {
	main := &WPARPlan{}
	if err := PlanWPARExec(&specs.Process{Args: []string{"id"}}, main); err != nil {
		t.Error(err)
	}
	for name, p := range map[string]*specs.Process{
		"terminal":     {Args: []string{"sh"}, Terminal: true},
		"new nosetuid": {Args: []string{"sh"}, NoNewPrivileges: true},
	} {
		if err := PlanWPARExec(p, main); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPlanHostLimits(t *testing.T) {
	// Shares are a weight, not a promise.
	if _, err := PlanHost(withResources(&specs.LinuxResources{CPU: &specs.LinuxCPU{Shares: ptr(uint64(2))}}), hostCfg, testHostname); err != nil {
		t.Error(err)
	}
	for name, r := range map[string]*specs.LinuxResources{
		"cpu":    {CPU: &specs.LinuxCPU{Quota: ptr(int64(1000))}},
		"memory": {Memory: &specs.LinuxMemory{Limit: ptr(int64(1))}},
		"pids":   {Pids: &specs.LinuxPids{Limit: ptr(int64(1))}},
	} {
		if _, err := PlanHost(withResources(r), hostCfg, testHostname); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPlanHostExec(t *testing.T) {
	main := &HostPlan{NoSetuid: true, NoDevices: true}
	p, err := PlanHostExec(&specs.Process{Args: []string{"id"}, User: nonRootUser}, main, hostCfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != nonRootUser.UID || p.Cwd != "/" {
		t.Errorf("plan: %+v", p)
	}
	if _, err := PlanHostExec(&specs.Process{Args: []string{"id"}}, main, hostCfg); !errors.Is(err, ErrUnsupported) {
		t.Errorf("exec as root in an unprivileged container: %v", err)
	}
}

func TestWPARAttributes(t *testing.T) {
	if a := (limits{}).wparAttributes(1); a != nil {
		t.Errorf("no limits: %v", a)
	}
	// Never zero, never above the host.
	if a := (limits{cpus: 0.001}).wparAttributes(96); !slices.Contains(a, "CPU=0%-1%,1%") {
		t.Error(a)
	}
	if a := (limits{cpus: 500}).wparAttributes(8); !slices.Contains(a, "CPU=0%-100%,100%") {
		t.Error(a)
	}
}

func TestHasStanza(t *testing.T) {
	const data = "* /wpool: is a comment\n/wpool2:\n\tdev = /dev/a\n\n/wpool:\n\tdev = /dev/b\n"
	if !hasStanza(data, "/wpool") || !hasStanza(data, "/wpool2") {
		t.Error("an entry was not found")
	}
	if hasStanza(data, "/wp") || hasStanza("* /wpool:\n/wpool/x:\n", "/wpool") {
		t.Error("found an entry that is not there")
	}
}

func TestStanzas(t *testing.T) {
	const before = "* a comment\n/:\n\tdev\t= /dev/hd4\n\n/wpars/wab:\n\tdev\t= /x\n\n/wpars/wabc:\n\tdev\t= /y\n\n/wpars/wab/usr:\n\tdev\t= /usr\n\n"
	fs := wparFilesystems("/wpool/wab", "/run/b/wpar-io", true, []HostMount{{Source: "/srv", Destination: "/data", ReadOnly: true, NoDev: true}})
	after := withStanzas(before, "wab", stanzas("wab", fs))
	want := []string{"/wpars/wab", "/wpars/wab/usr", "/wpars/wab/opt", "/wpars/wab/proc", "/wpars/wab/.containerd", "/wpars/wab/data"}
	if got := stanzaMounts(after, "wab"); !slices.Equal(got, want) {
		t.Errorf("mounts %v, want %v", got, want)
	}
	if !strings.Contains(after, "/wpars/wab/data:\n\tdev             = /srv\n\tvfs             = namefs\n\tmount           = false\n\ttype            = wab\n\toptions         = ro,nodev\n") {
		t.Errorf("no entry for the volume in:\n%s", after)
	}
	if strings.Contains(after, "= /x\n") || !strings.Contains(after, "/wpars/wabc:\n\tdev\t= /y\n") || !strings.HasPrefix(after, "* a comment\n/:\n\tdev\t= /dev/hd4\n") {
		t.Errorf("wrong entries replaced:\n%s", after)
	}
	// Adding and removing again leaves the file as it was, however often.
	clean := withStanzas(before, "wab", "")
	if again := withStanzas(withStanzas(clean, "wab", stanzas("wab", fs)), "wab", ""); again != clean {
		t.Errorf("not restored:\n%q\n%q", clean, again)
	}
}

func TestInstalledLevels(t *testing.T) {
	out := "bos:bos.rte:7.2.4.1: : :C: :Base Operating System Runtime: : : : : : :1:0:/:\nbos.mp64:bos.mp64:7.2.4.5: : :C: :x: : : : : : :1:0:/:2027\n"
	if got := installedLevels(out); got != "bos.rte:7.2.4.1\nbos.mp64:7.2.4.5" {
		t.Errorf("%q", got)
	}
}

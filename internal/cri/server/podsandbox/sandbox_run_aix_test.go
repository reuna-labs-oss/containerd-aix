//go:build aix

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

package podsandbox

import (
	"os"
	"testing"

	criconfig "github.com/containerd/containerd/v2/internal/cri/config"
	osinterface "github.com/containerd/containerd/v2/pkg/os"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	runtimespec "github.com/opencontainers/runtime-spec/specs-go"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func getRunPodSandboxTestData(_ criconfig.Config) (*runtime.PodSandboxConfig, *imagespec.ImageConfig, func(*testing.T, string, *runtimespec.Spec)) {
	config := &runtime.PodSandboxConfig{
		Annotations: map[string]string{"c": "d"},
	}
	imageConfig := &imagespec.ImageConfig{
		Entrypoint: []string{"/pause"},
	}
	specCheck := func(t *testing.T, id string, spec *runtimespec.Spec) {
	}
	return config, imageConfig, specCheck
}

func TestSandboxResolvConf(t *testing.T) {
	c := newControllerService()
	c.config.RootDir = t.TempDir()
	c.os = osinterface.RealOS{}
	if err := os.MkdirAll(c.getSandboxRootDir("s"), 0o700); err != nil {
		t.Fatal(err)
	}
	config := &runtime.PodSandboxConfig{DnsConfig: &runtime.DNSConfig{
		Servers:  []string{"172.30.0.10", "172.30.0.11"},
		Searches: []string{"demo.svc.cluster.local", "svc.cluster.local"},
		Options:  []string{"ndots:5"},
	}}
	// Without the network of the node there is no name server to reach.
	if err := c.setupSandboxFiles("s", config); err != nil {
		t.Fatal(err)
	}
	if a := c.sandboxAttachments("s", config); a != nil {
		t.Fatalf("a pod without network got %v", a)
	}
	if _, err := os.Stat(c.getResolvPath("s")); !os.IsNotExist(err) {
		t.Fatalf("a pod without network got a resolv.conf: %v", err)
	}

	config.Linux = &runtime.LinuxPodSandboxConfig{SecurityContext: &runtime.LinuxSandboxSecurityContext{
		NamespaceOptions: &runtime.NamespaceOption{Network: runtime.NamespaceMode_NODE},
	}}
	if err := c.setupSandboxFiles("s", config); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(c.getResolvPath("s"))
	if err != nil {
		t.Fatal(err)
	}
	want := "search demo.svc.cluster.local svc.cluster.local\nnameserver 172.30.0.10\nnameserver 172.30.0.11\noptions ndots:5\n"
	if string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
	mounts := c.sandboxAttachments("s", config).GetMounts()
	if len(mounts) != 1 || mounts[0].GetSource() != c.getResolvPath("s") || mounts[0].GetTarget() != "/etc/resolv.conf" {
		t.Errorf("unexpected mounts %v", mounts)
	}
}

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

package server

import (
	"context"
	"testing"

	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	runtimespec "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/internal/cri/config"
	"github.com/containerd/containerd/v2/pkg/oci"
)

var aixPlatform = imagespec.Platform{OS: "aix", Architecture: "ppc64"}

func aixTestConfigs() (*runtime.ContainerConfig, *runtime.PodSandboxConfig, *imagespec.ImageConfig) {
	ctr := &runtime.ContainerConfig{
		Metadata: &runtime.ContainerMetadata{Name: "app", Attempt: 1},
		Image:    &runtime.ImageSpec{Image: "sha256:c75bebcdd211f41b3a460c7bf82970ed6c75acaab9cd4c9a4e125b03ca113799"},
		Command:  []string{"/usr/bin/app"},
		Args:     []string{"serve"},
		Envs:     []*runtime.KeyValue{{Key: "K", Value: []byte("V")}},
	}
	sb := &runtime.PodSandboxConfig{
		Metadata:    &runtime.PodSandboxMetadata{Name: "pod", Uid: "uid", Namespace: "ns"},
		Annotations: map[string]string{},
	}
	img := &imagespec.ImageConfig{Env: []string{"PATH=/usr/bin"}}
	return ctr, sb, img
}

func buildAIXTestSpec(t *testing.T, ctr *runtime.ContainerConfig, sb *runtime.PodSandboxConfig, img *imagespec.ImageConfig, rt config.Runtime) (*runtimespec.Spec, error) {
	t.Helper()
	c := newTestCRIService()
	return c.buildContainerSpec(aixPlatform, "ctr-id", "sandbox-id", 0, "", "app", testImageName, ctr, sb, img, nil, rt, nil, nil)
}

func TestAIXContainerSpecDefaults(t *testing.T) {
	ctr, sb, img := aixTestConfigs()
	spec, err := buildAIXTestSpec(t, ctr, sb, img, config.Runtime{})
	require.NoError(t, err)

	assert.Nil(t, spec.Linux, "AIX spec must not carry Linux isolation it cannot enforce")
	assert.Nil(t, spec.Process.Capabilities)
	assert.Empty(t, spec.Mounts)
	assert.Equal(t, []string{"/usr/bin/app", "serve"}, spec.Process.Args)
	assert.Contains(t, spec.Process.Env, "K=V")
	assert.False(t, spec.Process.NoNewPrivileges)
	assert.False(t, spec.Root.Readonly)
	assert.Equal(t, "false", spec.Annotations[aixPrivilegedAnnotation])
	assert.Equal(t, "container", spec.Annotations["io.kubernetes.cri.container-type"])
}

func TestAIXContainerSpecSecurityContext(t *testing.T) {
	ctr, sb, img := aixTestConfigs()
	ctr.Linux = &runtime.LinuxContainerConfig{SecurityContext: &runtime.LinuxContainerSecurityContext{
		NoNewPrivs:     true,
		ReadonlyRootfs: true,
	}}
	spec, err := buildAIXTestSpec(t, ctr, sb, img, config.Runtime{})
	require.NoError(t, err)
	assert.True(t, spec.Process.NoNewPrivileges)
	assert.True(t, spec.Root.Readonly)
	assert.Nil(t, spec.Linux)
	assert.Equal(t, "false", spec.Annotations[aixPrivilegedAnnotation])
}

func TestAIXContainerSpecPrivileged(t *testing.T) {
	ctr, sb, img := aixTestConfigs()
	ctr.Linux = &runtime.LinuxContainerConfig{SecurityContext: &runtime.LinuxContainerSecurityContext{
		Privileged:   true,
		Capabilities: &runtime.Capability{AddCapabilities: []string{"NET_ADMIN"}},
	}}
	spec, err := buildAIXTestSpec(t, ctr, sb, img, config.Runtime{})
	require.NoError(t, err, "a privileged container's added capabilities are a subset of what it asks for")
	assert.Equal(t, "true", spec.Annotations[aixPrivilegedAnnotation])
	assert.Nil(t, spec.Process.Capabilities)
}

func TestAIXContainerSpecRefusesAddedCapabilities(t *testing.T) {
	ctr, sb, img := aixTestConfigs()
	ctr.Linux = &runtime.LinuxContainerConfig{SecurityContext: &runtime.LinuxContainerSecurityContext{
		Capabilities: &runtime.Capability{AddCapabilities: []string{"NET_BIND_SERVICE"}},
	}}
	_, err := buildAIXTestSpec(t, ctr, sb, img, config.Runtime{})
	require.ErrorContains(t, err, "adding capabilities is not supported on AIX")

}

func TestAIXDropCapabilities(t *testing.T) {
	ctr, _, img := aixTestConfigs()
	ctr.Linux = &runtime.LinuxContainerConfig{SecurityContext: &runtime.LinuxContainerSecurityContext{
		Capabilities:             &runtime.Capability{DropCapabilities: []string{"ALL"}},
		SupplementalGroupsPolicy: runtime.SupplementalGroupsPolicy_Strict,
	}}
	_, err := applyAIXPlatformOpts(t, ctr, img)
	require.ErrorContains(t, err, "runs as root", "root keeps its privileges")

	ctr.Linux.SecurityContext.RunAsUser = &runtime.Int64Value{Value: 1000}
	ctr.Linux.SecurityContext.RunAsGroup = &runtime.Int64Value{Value: 1000}
	_, err = applyAIXPlatformOpts(t, ctr, img)
	require.NoError(t, err, "another user has none to drop")
}

func TestAIXContainerSpecRefuses(t *testing.T) {
	for name, change := range map[string]func(*runtime.ContainerConfig, *runtime.PodSandboxConfig){
		"seccomp profile": func(c *runtime.ContainerConfig, _ *runtime.PodSandboxConfig) {
			c.Linux.SecurityContext.Seccomp = &runtime.SecurityProfile{ProfileType: runtime.SecurityProfile_Localhost, LocalhostRef: "x"}
		},
		"old seccomp field": func(c *runtime.ContainerConfig, _ *runtime.PodSandboxConfig) {
			c.Linux.SecurityContext.SeccompProfilePath = "localhost/x"
		},
		"AppArmor profile": func(c *runtime.ContainerConfig, _ *runtime.PodSandboxConfig) {
			c.Linux.SecurityContext.Apparmor = &runtime.SecurityProfile{ProfileType: runtime.SecurityProfile_Localhost, LocalhostRef: "x"}
		},
		"ulimits": func(c *runtime.ContainerConfig, _ *runtime.PodSandboxConfig) {
			c.Linux.SecurityContext.Ulimits = []*runtime.Ulimit{{}}
		},
		"sysctls": func(_ *runtime.ContainerConfig, s *runtime.PodSandboxConfig) {
			s.Linux = &runtime.LinuxPodSandboxConfig{Sysctls: map[string]string{"a": "b"}}
		},
		"propagation": func(c *runtime.ContainerConfig, _ *runtime.PodSandboxConfig) {
			c.Mounts = []*runtime.Mount{{ContainerPath: "/m", HostPath: "/", Propagation: runtime.MountPropagation_PROPAGATION_BIDIRECTIONAL}}
		},
		"cpuset": func(c *runtime.ContainerConfig, _ *runtime.PodSandboxConfig) {
			c.Linux.Resources = &runtime.LinuxContainerResources{CpusetCpus: "0"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctr, sb, img := aixTestConfigs()
			ctr.Linux = &runtime.LinuxContainerConfig{SecurityContext: &runtime.LinuxContainerSecurityContext{}}
			change(ctr, sb)
			_, err := buildAIXTestSpec(t, ctr, sb, img, config.Runtime{})
			require.ErrorContains(t, err, "not supported on AIX")
		})
	}
}

func TestAIXContainerSpecResourcesHostnameNamespaces(t *testing.T) {
	ctr, sb, img := aixTestConfigs()
	sb.Hostname = "pod"
	sb.Linux = &runtime.LinuxPodSandboxConfig{SecurityContext: &runtime.LinuxSandboxSecurityContext{
		NamespaceOptions: &runtime.NamespaceOption{Network: runtime.NamespaceMode_NODE, Pid: runtime.NamespaceMode_CONTAINER, Ipc: runtime.NamespaceMode_NODE},
	}}
	ctr.Linux = &runtime.LinuxContainerConfig{
		Resources: &runtime.LinuxContainerResources{CpuQuota: 50000, CpuPeriod: 100000, CpuShares: 512, MemoryLimitInBytes: 1 << 30, OomScoreAdj: 900},
		// What the kubelet sends for most pods.
		SecurityContext: &runtime.LinuxContainerSecurityContext{Seccomp: &runtime.SecurityProfile{ProfileType: runtime.SecurityProfile_RuntimeDefault}},
	}
	spec, err := buildAIXTestSpec(t, ctr, sb, img, config.Runtime{PodAnnotations: []string{"*"}})
	require.NoError(t, err)
	assert.Equal(t, "pod", spec.Hostname)
	assert.Contains(t, spec.Process.Env, "HOSTNAME=pod")
	assert.Equal(t, "network,ipc", spec.Annotations[aixHostNamespacesAnnotation])
	require.NotNil(t, spec.Linux)
	r := spec.Linux.Resources
	assert.Equal(t, &runtimespec.Linux{Resources: r}, spec.Linux, "nothing but resources")
	assert.EqualValues(t, 50000, *r.CPU.Quota)
	assert.EqualValues(t, 100000, *r.CPU.Period)
	assert.EqualValues(t, 512, *r.CPU.Shares)
	assert.EqualValues(t, 1<<30, *r.Memory.Limit)
}

func TestAIXPrivilegedAnnotationCannotBePassedThrough(t *testing.T) {
	ctr, sb, img := aixTestConfigs()
	sb.Annotations[aixPrivilegedAnnotation] = "true"
	ctr.Annotations = map[string]string{aixPrivilegedAnnotation: "true"}
	rt := config.Runtime{
		PodAnnotations:       []string{"io.kubernetes.cri.*"},
		ContainerAnnotations: []string{"io.kubernetes.cri.*"},
	}
	spec, err := buildAIXTestSpec(t, ctr, sb, img, rt)
	require.NoError(t, err)
	assert.Equal(t, "false", spec.Annotations[aixPrivilegedAnnotation])
}

func applyAIXPlatformOpts(t *testing.T, ctr *runtime.ContainerConfig, img *imagespec.ImageConfig) (*runtimespec.Spec, error) {
	t.Helper()
	c := newTestCRIService()
	c.config.DisableApparmor = true // on Linux, reading its profiles takes root
	opts, err := c.platformSpecOpts(aixPlatform, ctr, img)
	if err != nil {
		return nil, err
	}
	spec := &runtimespec.Spec{Process: &runtimespec.Process{}, Root: &runtimespec.Root{Path: "rootfs"}}
	return spec, oci.ApplyOpts(context.Background(), nil, &containers.Container{ID: "ctr-id"}, spec, opts...)
}

func TestAIXPlatformSpecOptsUser(t *testing.T) {
	ctr, _, img := aixTestConfigs()
	ctr.Linux = &runtime.LinuxContainerConfig{SecurityContext: &runtime.LinuxContainerSecurityContext{
		RunAsUser:                &runtime.Int64Value{Value: 1000680000},
		RunAsGroup:               &runtime.Int64Value{Value: 1000680000},
		SupplementalGroups:       []int64{2000, 3000},
		SupplementalGroupsPolicy: runtime.SupplementalGroupsPolicy_Strict,
	}}
	img.User = "4242:4242" // the security context wins over the image

	spec, err := applyAIXPlatformOpts(t, ctr, img)
	require.NoError(t, err)
	assert.Equal(t, uint32(1000680000), spec.Process.User.UID)
	assert.Equal(t, uint32(1000680000), spec.Process.User.GID)
	assert.ElementsMatch(t, []uint32{1000680000, 2000, 3000}, spec.Process.User.AdditionalGids)
}

func TestAIXPlatformSpecOptsImageUser(t *testing.T) {
	ctr, _, img := aixTestConfigs()
	ctr.Linux = &runtime.LinuxContainerConfig{SecurityContext: &runtime.LinuxContainerSecurityContext{
		SupplementalGroupsPolicy: runtime.SupplementalGroupsPolicy_Strict,
	}}
	img.User = "4242:4243"

	spec, err := applyAIXPlatformOpts(t, ctr, img)
	require.NoError(t, err)
	assert.Equal(t, uint32(4242), spec.Process.User.UID)
	assert.Equal(t, uint32(4243), spec.Process.User.GID)
}

func TestAIXPlatformSpecOptsGroupWithoutUser(t *testing.T) {
	ctr, _, img := aixTestConfigs()
	ctr.Linux = &runtime.LinuxContainerConfig{SecurityContext: &runtime.LinuxContainerSecurityContext{
		RunAsGroup: &runtime.Int64Value{Value: 1000},
	}}
	_, err := applyAIXPlatformOpts(t, ctr, img)
	require.ErrorContains(t, err, "without user")
}

func TestAIXSupplementalGroupsPolicyUnknown(t *testing.T) {
	ctr, _, img := aixTestConfigs()
	ctr.Linux = &runtime.LinuxContainerConfig{SecurityContext: &runtime.LinuxContainerSecurityContext{
		SupplementalGroupsPolicy: runtime.SupplementalGroupsPolicy(42),
	}}
	_, err := aixSupplementalGroupOpts(ctr, img)
	require.Error(t, err)
}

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

// This file is deliberately not named *_aix.go: it builds the spec for an AIX
// *target* and is compiled on every host, so it can be unit tested off AIX.

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	runtimespec "github.com/opencontainers/runtime-spec/specs-go"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/containerd/containerd/v2/core/containers"
	criconfig "github.com/containerd/containerd/v2/internal/cri/config"
	customopts "github.com/containerd/containerd/v2/internal/cri/opts"
	"github.com/containerd/containerd/v2/pkg/oci"
)

// aixPrivilegedAnnotation records whether the CRI container asked for
// securityContext.privileged. It is always written ("true" or "false") after
// pass-through annotations, so a pod cannot set it. The AIX shim refuses a
// container that asks for privilege its runtime handler does not grant; the
// handler, not the pod, decides what a container may do. The shim keeps its
// own copy of this name (internal/wpar) to stay free of CRI dependencies.
const aixPrivilegedAnnotation = "io.kubernetes.cri.aix-privileged"

// aixHostNamespacesAnnotation records which namespaces of the node the pod asked
// to share ("network", "pid", "ipc", joined by commas). The shim knows which of
// them its mode can share, and it is as tamper-proof as the one above.
const aixHostNamespacesAnnotation = "io.kubernetes.cri.aix-host-namespaces"

// buildAIXSpec builds the spec options for an AIX container.
//
// AIX reuses the Linux fields of the CRI container config: AIX is a Unix and
// the meanings of run_as_user, run_as_group, supplemental_groups,
// readonly_rootfs and no_new_privs carry over unchanged. Those fields are
// mapped here and in platformSpecOpts, the resource limits in
// aixResources, and host namespaces in an annotation; the shim enforces or
// refuses them, depending on its mode. What no mode can honour is refused here
// (see checkAIXSecurity). What is left is without effect, as on a Linux host that
// has the mechanism disabled: SELinux labels, the RuntimeDefault profiles of
// seccomp and AppArmor, and the masked and read-only paths in /proc.
func (c *criService) buildAIXSpec(
	sandboxID string,
	containerName string,
	imageName string,
	config *runtime.ContainerConfig,
	sandboxConfig *runtime.PodSandboxConfig,
	imageConfig *imagespec.ImageConfig,
	extraMounts []*runtime.Mount,
	ociRuntime criconfig.Runtime,
) ([]oci.SpecOpts, error) {
	securityContext := config.GetLinux().GetSecurityContext()
	privileged := securityContext.GetPrivileged()

	if err := checkAIXSecurity(securityContext.GetSeccomp(), securityContext.GetSeccompProfilePath(),
		securityContext.GetApparmor(), securityContext.GetApparmorProfile(), sandboxConfig); err != nil {
		return nil, err
	}
	if len(securityContext.GetUlimits()) > 0 {
		return nil, errors.New("ulimits are not supported on AIX")
	}
	for _, m := range append(slices.Clone(config.GetMounts()), extraMounts...) {
		if err := checkAIXMount(m); err != nil {
			return nil, err
		}
	}
	resources, err := aixResources(config.GetLinux().GetResources())
	if err != nil {
		return nil, err
	}

	// A non-privileged container asking for added capabilities wants a
	// privilege the AIX runtimes have no way to give it. A privileged one
	// already runs as root on a handler that allows it.
	if add := securityContext.GetCapabilities().GetAddCapabilities(); len(add) > 0 && !privileged {
		return nil, fmt.Errorf("adding capabilities is not supported on AIX: %v", add)
	}

	specOpts, err := c.buildDarwinSpec(
		sandboxID,
		containerName,
		imageName,
		config,
		sandboxConfig,
		imageConfig,
		extraMounts,
		ociRuntime,
	)
	if err != nil {
		return nil, err
	}

	if securityContext.GetNoNewPrivs() {
		specOpts = append(specOpts, oci.WithNoNewPrivileges)
	}
	if securityContext.GetReadonlyRootfs() {
		specOpts = append(specOpts, oci.WithRootFSReadonly())
	}

	if resources != nil {
		specOpts = append(specOpts, func(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
			s.Linux = &runtimespec.Linux{Resources: resources}
			return nil
		})
	}
	if h := sandboxConfig.GetHostname(); h != "" {
		specOpts = append(specOpts, oci.WithHostname(h), oci.WithEnv([]string{"HOSTNAME=" + h}))
	}

	// Last, so a pass-through annotation of the same name is overwritten.
	specOpts = append(specOpts,
		customopts.WithAnnotation(aixPrivilegedAnnotation, strconv.FormatBool(privileged)),
		customopts.WithAnnotation(aixHostNamespacesAnnotation, aixHostNamespaces(sandboxConfig)))

	return specOpts, nil
}

// checkAIXSecurity refuses security settings that AIX has no equivalent for.
func checkAIXSecurity(seccomp *runtime.SecurityProfile, seccompPath string, apparmor *runtime.SecurityProfile, apparmorPath string, sandboxConfig *runtime.PodSandboxConfig) error {
	if seccomp.GetProfileType() == runtime.SecurityProfile_Localhost || strings.HasPrefix(seccompPath, "localhost/") {
		return errors.New("seccomp profiles are not supported on AIX")
	}
	if apparmor.GetProfileType() == runtime.SecurityProfile_Localhost || strings.HasPrefix(apparmorPath, "localhost/") {
		return errors.New("AppArmor profiles are not supported on AIX")
	}
	if s := sandboxConfig.GetLinux().GetSysctls(); len(s) > 0 {
		return fmt.Errorf("sysctls are not supported on AIX: %v", s)
	}
	// POD is the zero value of the mode.
	if u := sandboxConfig.GetLinux().GetSecurityContext().GetNamespaceOptions().GetUsernsOptions(); u != nil && u.GetMode() == runtime.NamespaceMode_POD {
		return errors.New("user namespaces are not supported on AIX")
	}
	return nil
}

func checkAIXMount(m *runtime.Mount) error {
	switch {
	case m.GetPropagation() != runtime.MountPropagation_PROPAGATION_PRIVATE:
		return fmt.Errorf("mount %s: mount propagation is not supported on AIX", m.GetContainerPath())
	case m.GetRecursiveReadOnly():
		return fmt.Errorf("mount %s: recursive read-only mounts are not supported on AIX", m.GetContainerPath())
	case len(m.GetUidMappings())+len(m.GetGidMappings()) > 0:
		return fmt.Errorf("mount %s: ID-mapped mounts are not supported on AIX", m.GetContainerPath())
	}
	return nil
}

// aixHostNamespaces returns the value of aixHostNamespacesAnnotation.
func aixHostNamespaces(config *runtime.PodSandboxConfig) string {
	var ns []string
	opts := config.GetLinux().GetSecurityContext().GetNamespaceOptions()
	if opts.GetNetwork() == runtime.NamespaceMode_NODE {
		ns = append(ns, "network")
	}
	if opts.GetPid() == runtime.NamespaceMode_NODE {
		ns = append(ns, "pid")
	}
	if opts.GetIpc() == runtime.NamespaceMode_NODE {
		ns = append(ns, "ipc")
	}
	return strings.Join(ns, ",")
}

// aixResources converts the CPU and memory limits. The OOM score is an
// adjustment for a mechanism that AIX does not have, and no promise.
func aixResources(r *runtime.LinuxContainerResources) (*runtimespec.LinuxResources, error) {
	if r == nil {
		return nil, nil
	}
	if r.GetCpusetCpus() != "" || r.GetCpusetMems() != "" {
		return nil, errors.New("cpusets are not supported on AIX")
	}
	for _, h := range r.GetHugepageLimits() {
		if h.GetLimit() > 0 {
			return nil, errors.New("huge pages are not supported on AIX")
		}
	}
	if len(r.GetUnified()) > 0 {
		return nil, errors.New("cgroup v2 resources are not supported on AIX")
	}
	res := &runtimespec.LinuxResources{}
	if shares, quota, period := r.GetCpuShares(), r.GetCpuQuota(), r.GetCpuPeriod(); shares > 0 || quota > 0 {
		res.CPU = &runtimespec.LinuxCPU{}
		if shares > 0 {
			s := uint64(shares)
			res.CPU.Shares = &s
		}
		if quota > 0 {
			res.CPU.Quota = &quota
			if period > 0 {
				p := uint64(period)
				res.CPU.Period = &p
			}
		}
	}
	if limit := r.GetMemoryLimitInBytes(); limit > 0 {
		res.Memory = &runtimespec.LinuxMemory{Limit: &limit}
	}
	if res.CPU == nil && res.Memory == nil {
		return nil, nil
	}
	return res, nil
}

// aixDropCapabilities checks, when the user is known, that the capabilities to
// drop can be: a process that is not root has none on AIX. Root keeps its
// privileges, so dropping any of them is refused.
func aixDropCapabilities(config *runtime.ContainerConfig) oci.SpecOpts {
	return func(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
		drop := config.GetLinux().GetSecurityContext().GetCapabilities().GetDropCapabilities()
		if len(drop) > 0 && (s.Process == nil || s.Process.User.UID == 0) {
			return fmt.Errorf("dropping capabilities of a container that runs as root is not supported on AIX: %v", drop)
		}
		return nil
	}
}

// aixSupplementalGroupOpts mirrors the Linux supplemental group handling: with
// the Merge policy the groups the image's /etc/group lists for the user are
// added to the ones in the security context; with Strict only the security
// context's groups are used.
func aixSupplementalGroupOpts(config *runtime.ContainerConfig, imageConfig *imagespec.ImageConfig) ([]oci.SpecOpts, error) {
	securityContext := config.GetLinux().GetSecurityContext()
	userstr := "0" // runtime default
	if securityContext.GetRunAsUsername() != "" {
		userstr = securityContext.GetRunAsUsername()
	} else if securityContext.GetRunAsUser() != nil {
		userstr = strconv.FormatInt(securityContext.GetRunAsUser().GetValue(), 10)
	} else if imageConfig.User != "" {
		userstr, _, _ = strings.Cut(imageConfig.User, ":")
	}

	switch securityContext.GetSupplementalGroupsPolicy() {
	case runtime.SupplementalGroupsPolicy_Merge:
		return []oci.SpecOpts{
			customopts.WithAdditionalGIDs(userstr),
			customopts.WithSupplementalGroups(securityContext.GetSupplementalGroups()),
		}, nil
	case runtime.SupplementalGroupsPolicy_Strict:
		return []oci.SpecOpts{
			customopts.WithSupplementalGroups(securityContext.GetSupplementalGroups()),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported SupplementalGroupsPolicy=%d", securityContext.GetSupplementalGroupsPolicy())
	}
}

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
	"fmt"
	"strconv"
	"strings"

	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"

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

// buildAIXSpec builds the spec options for an AIX container.
//
// AIX reuses the Linux fields of the CRI container config: AIX is a Unix and
// the meanings of run_as_user, run_as_group, supplemental_groups,
// readonly_rootfs and no_new_privs carry over unchanged. Those fields are
// mapped here and in platformSpecOpts. Everything else in the Linux security
// context (capabilities, seccomp, AppArmor, SELinux, namespaces, sysctls,
// resources) describes Linux mechanisms and is not translated. Granting
// requests that cannot be honoured are refused rather than dropped.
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

	// Last, so a pass-through annotation of the same name is overwritten.
	specOpts = append(specOpts,
		customopts.WithAnnotation(aixPrivilegedAnnotation, strconv.FormatBool(privileged)))

	return specOpts, nil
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

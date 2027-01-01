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
	"fmt"
	"slices"
	"strings"

	apitypes "github.com/containerd/containerd/api/types"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/internal/cri/annotations"
	"github.com/containerd/containerd/v2/internal/cri/util"
	"github.com/containerd/containerd/v2/pkg/oci"
	imagespec "github.com/opencontainers/image-spec/specs-go/v1"
	runtimespec "github.com/opencontainers/runtime-spec/specs-go"
	runtime "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func (c *Controller) sandboxContainerSpec(id string, config *runtime.PodSandboxConfig, imageConfig *imagespec.ImageConfig, _ string, _ string, runtimePodAnnotations []string) (*runtimespec.Spec, error) {
	if s := config.GetLinux().GetSysctls(); len(s) > 0 {
		return nil, fmt.Errorf("sysctls are not supported on AIX: %v", s)
	}
	// The pause image must have an entrypoint or cmd.
	if len(imageConfig.Entrypoint) == 0 && len(imageConfig.Cmd) == 0 {
		return nil, fmt.Errorf("invalid empty entrypoint and cmd in image config %+v", imageConfig)
	}
	specOpts := []oci.SpecOpts{
		oci.WithEnv(imageConfig.Env),
		oci.WithProcessArgs(slices.Concat(imageConfig.Entrypoint, imageConfig.Cmd)...),
	}
	if imageConfig.WorkingDir != "" {
		specOpts = append(specOpts, oci.WithProcessCwd(imageConfig.WorkingDir))
	}
	// Passthrough first, so that a pod cannot override the CRI annotations.
	specOpts = append(specOpts,
		oci.WithAnnotations(util.GetPassthroughAnnotations(config.Annotations, runtimePodAnnotations)),
		oci.WithAnnotations(annotations.DefaultCRIAnnotations(id, "", c.getSandboxImageName(), config, true)),
	)
	// The shim refuses what its mode cannot share; see aixHostNamespaces in the
	// server package.
	var ns []string
	nsOpts := config.GetLinux().GetSecurityContext().GetNamespaceOptions()
	for _, o := range []struct {
		name string
		mode runtime.NamespaceMode
	}{{"network", nsOpts.GetNetwork()}, {"pid", nsOpts.GetPid()}, {"ipc", nsOpts.GetIpc()}} {
		if o.mode == runtime.NamespaceMode_NODE {
			ns = append(ns, o.name)
		}
	}
	specOpts = append(specOpts, oci.WithAnnotations(map[string]string{
		"io.kubernetes.cri.aix-host-namespaces": strings.Join(ns, ","),
	}))
	return c.runtimeSpec(id, specOpts...)
}

// sandboxContainerSpecOpts generates OCI spec options for
// the sandbox container.
func (c *Controller) sandboxContainerSpecOpts(config *runtime.PodSandboxConfig, imageConfig *imagespec.ImageConfig) ([]oci.SpecOpts, error) {
	return []oci.SpecOpts{}, nil
}

// setupSandboxFiles sets up necessary sandbox files including /dev/shm, /etc/hosts,
// /etc/resolv.conf and /etc/hostname.
func (c *Controller) setupSandboxFiles(id string, config *runtime.PodSandboxConfig) error {
	return nil
}

func (c *Controller) sandboxAttachments(id string, config *runtime.PodSandboxConfig) *apitypes.SandboxAttachments {
	return nil
}

// cleanupSandboxFiles unmount some sandbox files, we rely on the removal of sandbox root directory to
// remove these files. Unmount should *NOT* return error if the mount point is already unmounted.
func (c *Controller) cleanupSandboxFiles(id string, config *runtime.PodSandboxConfig) error {
	return nil
}

// sandboxSnapshotterOpts generates any platform specific snapshotter options
// for a sandbox container.
func sandboxSnapshotterOpts(config *runtime.PodSandboxConfig) ([]snapshots.Opt, error) {
	return []snapshots.Opt{}, nil
}

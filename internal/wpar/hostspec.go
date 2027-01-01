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

// Host mode runs a container as a process tree in the AIX global environment,
// chrooted into its image. It provides no namespace of any kind: the process
// shares the host's process table, network stack, SysV IPC, hostname and mount
// table. What it does provide:
//
//   - its own root: a chroot into the image (over the WPAR template when one
//     exists), with the host's /usr and /opt mounted read-only;
//   - identity: the spec's uid, gid and supplementary groups;
//   - in the unprivileged tier, a refusal to run as uid 0 or with gid 0 (the
//     AIX "system" group, which owns writable host files), and nosuid,nodev on
//     every mount, so neither the image nor a volume can supply a setuid
//     binary or a device node;
//   - an end: when the main process ends, or is killed, the runtime kills every
//     process whose root is the container's, whatever session it moved to.
//
// Everything in the spec that asks for more than that is refused, not
// ignored. PlanHost is pure, so this policy is unit-tested off AIX.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// ErrUnsupported wraps every refusal, so callers can map it to
// InvalidArgument.
var ErrUnsupported = errors.New("not supported by the AIX runtime")

// ErrPrivilegeNotGranted is returned, in either mode, for a container that
// asks for more privilege than its runtime handler grants.
var ErrPrivilegeNotGranted = errors.New("privilege not granted by the runtime handler")

const (
	// criContainerTypeAnnotation and criContainerTypeSandbox identify the CRI
	// pod sandbox ("pause") container. The constants live in the CRI plugin,
	// which this package should not import.
	criContainerTypeAnnotation = "io.kubernetes.cri.container-type"
	criContainerTypeSandbox    = "sandbox"

	// criPrivilegedAnnotation is set by the CRI plugin to "true" or "false"
	// from the container's securityContext.privileged, after pass-through
	// annotations, so a pod cannot forge it.
	criPrivilegedAnnotation = "io.kubernetes.cri.aix-privileged"

	// aixNobody is the uid and gid of AIX's "nobody" (-2 as a 32-bit value).
	aixNobody = 4294967294

	// criHostNamespacesAnnotation is set by the CRI plugin to the namespaces
	// of the node that the pod asked to share ("pid", "ipc", "pid,ipc" or
	// ""), in the same way.
	criHostNamespacesAnnotation = "io.kubernetes.cri.aix-host-namespaces"

	// hostDevDir is replaced by a per-container directory holding only the
	// device nodes the runtime creates; mounts may go below it.
	hostDevDir = "/dev"
)

// hostSharedDirs are mounted read-only from the host into every host-mode
// container, as a system WPAR shares them. /proc is the host's.
var hostSharedDirs = []string{"/usr", "/opt", "/proc"}

// underHostShared reports whether the container path p is one of
// hostSharedDirs or below one, and which.
func underHostShared(p string) (string, bool) {
	p = filepath.Clean(p)
	for _, sys := range hostSharedDirs {
		if p == sys || strings.HasPrefix(p, sys+"/") {
			return sys, true
		}
	}
	return "", false
}

// HostPlan is everything the host runtime needs from a validated spec.
type HostPlan struct {
	Args []string
	Env  []string
	Cwd  string

	UID            uint32
	GID            uint32
	AdditionalGids []uint32

	ReadonlyRoot bool
	// NoSetuid and NoDevices are applied to the root and to every mount.
	NoSetuid  bool
	NoDevices bool

	Mounts []HostMount
}

// HostMount is one validated spec mount, to be made with namefs.
type HostMount struct {
	Source      string
	Destination string // absolute, inside the container root
	ReadOnly    bool
	NoSuid      bool
	NoDev       bool
}

func refuse(format string, a ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, a...), ErrUnsupported)
}

// CheckPrivilegeRequest refuses a container whose CRI security context asked
// for privilege that the runtime handler does not grant. Only a host-mode
// handler configured privileged grants it; a system WPAR is never privileged
// on the host. A spec without the annotation (ctr, or a client other than
// CRI) asks for nothing.
func CheckPrivilegeRequest(spec *specs.Spec, cfg RuntimeConfig) error {
	if spec == nil {
		return nil
	}
	v, ok := spec.Annotations[criPrivilegedAnnotation]
	if !ok {
		return nil
	}
	switch v {
	case "false":
		return nil
	case "true":
		if cfg.Mode == ModeHost && cfg.Privileged {
			return nil
		}
		return fmt.Errorf("privileged container on a %s handler that is not privileged: %w", cfg.Mode, ErrPrivilegeNotGranted)
	default:
		return fmt.Errorf("annotation %s=%q: %w", criPrivilegedAnnotation, v, ErrPrivilegeNotGranted)
	}
}

// PlanHostExec validates a process to be run in an existing host container with
// the plan main. It is held to the same rules as the container itself.
func PlanHostExec(proc *specs.Process, main *HostPlan, cfg RuntimeConfig) (*HostPlan, error) {
	if proc == nil || len(proc.Args) == 0 {
		return nil, fmt.Errorf("the process has no args")
	}
	if err := checkProcess(proc, cfg); err != nil {
		return nil, err
	}
	p := *main
	p.Args, p.Env, p.Cwd = proc.Args, proc.Env, proc.Cwd
	p.UID, p.GID, p.AdditionalGids = proc.User.UID, proc.User.GID, proc.User.AdditionalGids
	if p.Cwd == "" {
		p.Cwd = "/"
	}
	if err := checkIdentity(&specs.Spec{}, &p, cfg); err != nil {
		return nil, err
	}
	return &p, nil
}

// PlanHost validates spec for host mode and returns the plan. hostname is the
// node's hostname; a spec asking for a different one is refused, since host
// mode cannot give a container its own.
func PlanHost(spec *specs.Spec, cfg RuntimeConfig, hostname string) (*HostPlan, error) {
	if cfg.Mode != ModeHost {
		return nil, fmt.Errorf("PlanHost called with mode %q", cfg.Mode)
	}
	if spec == nil || spec.Process == nil || len(spec.Process.Args) == 0 {
		return nil, fmt.Errorf("spec has no process args")
	}
	if err := CheckPrivilegeRequest(spec, cfg); err != nil {
		return nil, fmt.Errorf("%w: %w", err, ErrUnsupported)
	}
	if err := checkPlatformSections(spec); err != nil {
		return nil, err
	}
	limits, err := readLimits(spec)
	if err != nil {
		return nil, err
	}
	if err := limits.refuseHard(); err != nil {
		return nil, err
	}
	if err := checkProcess(spec.Process, cfg); err != nil {
		return nil, err
	}
	if spec.Hostname != "" && spec.Hostname != hostname {
		return nil, refuse("hostname %q differs from the node's %q; host mode shares the node's hostname", spec.Hostname, hostname)
	}

	p := &HostPlan{
		Args:      spec.Process.Args,
		Env:       spec.Process.Env,
		Cwd:       spec.Process.Cwd,
		UID:       spec.Process.User.UID,
		GID:       spec.Process.User.GID,
		NoSetuid:  !cfg.Privileged || spec.Process.NoNewPrivileges,
		NoDevices: !cfg.Privileged,
	}
	p.AdditionalGids = append(p.AdditionalGids, spec.Process.User.AdditionalGids...)
	if p.Cwd == "" {
		p.Cwd = "/"
	}
	if spec.Root != nil {
		p.ReadonlyRoot = spec.Root.Readonly
	}

	if err := checkIdentity(spec, p, cfg); err != nil {
		return nil, err
	}

	for i, m := range spec.Mounts {
		hm, err := planMount(m, p.NoSetuid, p.NoDevices)
		if err != nil {
			return nil, fmt.Errorf("mount %d (%s): %w", i, m.Destination, err)
		}
		p.Mounts = append(p.Mounts, hm)
	}
	return p, nil
}

// checkPlatformSections refuses, in either mode, the parts of a spec that
// neither runtime implements.
func checkPlatformSections(spec *specs.Spec) error {
	if spec.Linux != nil {
		// The AIX default spec has no Linux section (pkg/oci). The CRI plugin
		// adds one to carry the resource limits; anything else in it asks for
		// namespaces, cgroups, seccomp or masked paths.
		rest := *spec.Linux
		rest.Resources = nil
		if !reflect.DeepEqual(rest, specs.Linux{}) {
			return refuse("the spec has a Linux section with more than resources (namespaces, cgroups, seccomp, devices)")
		}
	}
	if spec.Domainname != "" {
		return refuse("domainname")
	}
	if h := spec.Hooks; h != nil && (len(h.Prestart)+len(h.CreateRuntime)+len(h.CreateContainer)+
		len(h.StartContainer)+len(h.Poststart)+len(h.Poststop) > 0) {
		return refuse("OCI hooks")
	}
	switch {
	case spec.Solaris != nil:
		return refuse("the spec has a Solaris section")
	case spec.Windows != nil:
		return refuse("the spec has a Windows section")
	case spec.VM != nil:
		return refuse("the spec has a VM section")
	case spec.ZOS != nil:
		return refuse("the spec has a z/OS section")
	case spec.FreeBSD != nil:
		return refuse("the spec has a FreeBSD section")
	}
	return nil
}

// checkProcess refuses process settings that a host container cannot have.
func checkProcess(proc *specs.Process, cfg RuntimeConfig) error {
	if err := checkProcessCommon(proc); err != nil {
		return err
	}
	if c := proc.Capabilities; c != nil {
		if cfg.Privileged {
			// A privileged host container keeps every privilege root has;
			// a capability list would promise a limit that is not applied.
			return refuse("capabilities on a privileged host container (AIX privilege limits are not implemented)")
		}
		// An unprivileged container never runs as root, and a numeric uid
		// with no user entry holds no AIX privileges, so only sets that
		// would grant something are refused.
		if len(c.Effective)+len(c.Permitted)+len(c.Ambient) > 0 {
			return refuse("capabilities that grant privileges to a non-root host container")
		}
	}
	return nil
}

// checkProcessCommon refuses process settings neither mode implements.
func checkProcessCommon(proc *specs.Process) error {
	switch {
	case proc.Terminal:
		return refuse("terminal")
	case proc.User.Username != "":
		return refuse("user.username (Windows only)")
	case proc.User.Umask != nil:
		return refuse("user.umask")
	case len(proc.Rlimits) > 0:
		return refuse("rlimits")
	case proc.ApparmorProfile != "":
		return refuse("apparmorProfile")
	case proc.SelinuxLabel != "":
		return refuse("selinuxLabel")
	case proc.OOMScoreAdj != nil:
		return refuse("oomScoreAdj")
	case proc.Scheduler != nil:
		return refuse("scheduler")
	case proc.IOPriority != nil:
		return refuse("ioPriority")
	case proc.ExecCPUAffinity != nil:
		return refuse("execCPUAffinity")
	}
	if proc.Cwd != "" && !filepath.IsAbs(proc.Cwd) {
		return fmt.Errorf("process cwd %q is not absolute", proc.Cwd)
	}
	return nil
}

func checkIdentity(spec *specs.Spec, p *HostPlan, cfg RuntimeConfig) error {
	if cfg.Privileged {
		return nil
	}
	if p.UID == 0 && p.GID == 0 && len(p.AdditionalGids) == 0 &&
		spec.Annotations[criContainerTypeAnnotation] == criContainerTypeSandbox {
		// The CRI pod sandbox image sets no user. Its process only waits
		// for a signal, so run it as nobody rather than refuse every pod.
		p.UID, p.GID = aixNobody, aixNobody
		return nil
	}
	if p.UID == 0 {
		return refuse("uid 0 in an unprivileged host container; use a privileged runtime handler")
	}
	if p.GID == 0 {
		return refuse("gid 0 (the AIX system group) in an unprivileged host container")
	}
	for _, g := range p.AdditionalGids {
		if g == 0 {
			return refuse("supplementary gid 0 (the AIX system group) in an unprivileged host container")
		}
	}
	return nil
}

// planMount accepts only bind-style mounts, which namefs can make, and only
// the options that mean the same thing on AIX.
func planMount(m specs.Mount, noSetuid, noDevices bool) (HostMount, error) {
	hm := HostMount{Source: m.Source, Destination: m.Destination}
	bind := m.Type == "bind" || m.Type == "rbind" || m.Type == "namefs"
	for _, o := range m.Options {
		switch o {
		case "bind", "rbind":
			bind = true
		case "ro":
			hm.ReadOnly = true
		case "rw":
			hm.ReadOnly = false
		case "nosuid":
			hm.NoSuid = true
		case "nodev":
			hm.NoDev = true
		case "noexec":
			// mount(1) of AIX prints a warning, and mounts without it.
			return HostMount{}, refuse("mount option %q", o)
		case "suid", "dev", "exec":
			// Defaults; the tier may still override suid and dev below.
		case "private", "rprivate":
			// No propagation is the only behaviour namefs has.
		default:
			return HostMount{}, refuse("mount option %q", o)
		}
	}
	if !bind {
		return HostMount{}, refuse("mount type %q (only bind mounts)", m.Type)
	}
	if !filepath.IsAbs(m.Source) {
		return HostMount{}, fmt.Errorf("source %q is not absolute", m.Source)
	}
	if !filepath.IsAbs(m.Destination) {
		return HostMount{}, fmt.Errorf("destination %q is not absolute", m.Destination)
	}
	hm.Destination = filepath.Clean(m.Destination)
	if hm.Destination == "/" {
		return HostMount{}, refuse("a mount over the container root")
	}
	if hm.Destination == hostDevDir {
		return HostMount{}, refuse("a mount over %s (the runtime provides it)", hostDevDir)
	}
	if sys, ok := underHostShared(hm.Destination); ok {
		// These are the host's own directories, mounted read-only into the
		// container; a mount below them would land on the host.
		return HostMount{}, refuse("a mount at or below %s (shared read-only from the host)", sys)
	}
	hm.NoSuid = hm.NoSuid || noSetuid
	hm.NoDev = hm.NoDev || noDevices
	return hm, nil
}

// resolveInRoot returns the host path that unsafePath names inside root,
// resolving symlinks as if root were "/": no component, and no symlink
// target, can lead outside root. Components that do not exist yet are joined
// lexically. The caller must ensure nothing changes the tree under root
// concurrently; at Create no container process exists yet.
func resolveInRoot(root, unsafePath string) (string, error) {
	const maxSymlinks = 255
	root = filepath.Clean(root)
	pending := strings.Split(filepath.Clean("/"+unsafePath), "/")
	current := "/" // the resolved path so far, relative to root
	links := 0
	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			current = filepath.Dir(current)
			continue
		}
		next := filepath.Join(current, comp)
		fi, err := os.Lstat(filepath.Join(root, next))
		if errors.Is(err, os.ErrNotExist) {
			if !slices.Contains(pending, "..") {
				// Nothing below a missing component exists, so the rest is
				// purely lexical.
				return filepath.Join(root, next, filepath.Join(pending...)), nil
			}
			// A later ".." can climb back out of the missing part into
			// components that do exist, so keep resolving.
			current = next
			continue
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			current = next
			continue
		}
		if links++; links > maxSymlinks {
			return "", fmt.Errorf("too many symlinks resolving %q", unsafePath)
		}
		target, err := os.Readlink(filepath.Join(root, next))
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			current = "/"
		}
		pending = append(strings.Split(target, "/"), pending...)
	}
	return filepath.Join(root, current), nil
}

// defaultHostPath is used when the container's environment has no PATH.
const defaultHostPath = "/usr/bin:/usr/sbin:/bin:/sbin"

// lookPathInRoot finds the executable for argv0 the way execvp would inside
// the container: a name containing a slash is taken as is (relative to cwd),
// anything else is searched for in the container's PATH. It returns the path
// as seen inside the container, for exec after chroot.
func lookPathInRoot(root, argv0 string, env []string, cwd string) (string, error) {
	isExec := func(p string) bool {
		hp, err := resolveInRoot(root, p)
		if err != nil {
			return false
		}
		fi, err := os.Stat(hp)
		return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
	}
	if strings.Contains(argv0, "/") {
		p := argv0
		if !filepath.IsAbs(p) {
			p = filepath.Join(cwd, p)
		}
		if !isExec(p) {
			return "", fmt.Errorf("%s: not an executable file in the container", argv0)
		}
		return p, nil
	}
	path := defaultHostPath
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PATH="); ok {
			path = v // the last PATH wins, as in the environment itself
		}
	}
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue // a relative PATH entry would depend on cwd; skip it
		}
		if p := filepath.Join(dir, argv0); isExec(p) {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: not found in the container's PATH %q", argv0, path)
}

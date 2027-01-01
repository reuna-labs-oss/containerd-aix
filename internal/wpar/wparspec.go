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
	"fmt"
	"path"
	"slices"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// WPARPlan is everything WPAR mode needs from a validated spec.
//
// A system WPAR gives the container its own process table, SysV IPC, hostname
// and root, and a loopback interface. What the spec asks for beyond the fields
// below is refused, not ignored.
type WPARPlan struct {
	Process  *specs.Process
	Hostname string // empty for the name of the WPAR
	// NoSetuid is applied to the root, the shared directories and the mounts.
	NoSetuid bool
	Mounts   []HostMount
	Limits   limits
}

// wparIODir is where a WPAR sees the FIFOs for the input of its processes.
const wparIODir = "/.containerd"

// PlanWPAR validates spec for WPAR mode and returns the plan. It is pure.
func PlanWPAR(spec *specs.Spec, cfg RuntimeConfig) (*WPARPlan, error) {
	if cfg.Mode != ModeWPAR {
		return nil, fmt.Errorf("PlanWPAR called with mode %q", cfg.Mode)
	}
	if spec == nil || spec.Process == nil || len(spec.Process.Args) == 0 {
		return nil, fmt.Errorf("spec has no process args")
	}
	if err := CheckPrivilegeRequest(spec, cfg); err != nil {
		return nil, err
	}
	if err := checkHostNamespaces(spec, cfg); err != nil {
		return nil, err
	}
	if err := checkPlatformSections(spec); err != nil {
		return nil, err
	}
	l, err := readLimits(spec)
	if err != nil {
		return nil, err
	}
	if err := checkWPARProcess(spec.Process); err != nil {
		return nil, err
	}
	if err := checkHostname(spec.Hostname); err != nil {
		return nil, err
	}
	if spec.Root != nil && spec.Root.Readonly {
		return nil, refuse("a read-only root file system in WPAR mode (the system processes of a WPAR write to it); use a host-mode runtime handler")
	}
	p := &WPARPlan{
		Process:  spec.Process,
		Hostname: spec.Hostname,
		NoSetuid: spec.Process.NoNewPrivileges,
		Limits:   l,
	}
	for i, m := range spec.Mounts {
		// A WPAR has no network. With a name server that it cannot reach, each
		// lookup, such as those of its start scripts, would wait for a timeout.
		if path.Clean(m.Destination) == "/etc/resolv.conf" {
			continue
		}
		hm, err := planMount(m, p.NoSetuid, true)
		if err == nil {
			err = checkStanzaPaths(hm)
		}
		if err != nil {
			return nil, fmt.Errorf("mount %d (%s): %w", i, m.Destination, err)
		}
		p.Mounts = append(p.Mounts, hm)
	}
	return p, nil
}

// PlanWPARExec validates a process to be run in an existing WPAR.
func PlanWPARExec(proc *specs.Process, main *WPARPlan) error {
	if proc == nil || len(proc.Args) == 0 {
		return fmt.Errorf("the process has no args")
	}
	if proc.NoNewPrivileges && !main.NoSetuid {
		return refuse("noNewPrivileges for an additional process only")
	}
	return checkWPARProcess(proc)
}

func checkWPARProcess(proc *specs.Process) error {
	if err := checkProcessCommon(proc); err != nil {
		return err
	}
	if c := proc.Capabilities; c != nil {
		// As in host mode, a process that is not root has no privileges to
		// take away. The privileges of root in a WPAR cannot be set here.
		if proc.User.UID == 0 {
			return refuse("capabilities for root in a WPAR")
		}
		if len(c.Effective)+len(c.Permitted)+len(c.Ambient) > 0 {
			return refuse("capabilities that grant privileges to a non-root container")
		}
	}
	return nil
}

// checkHostNamespaces refuses a pod that wants to share what a WPAR separates.
func checkHostNamespaces(spec *specs.Spec, cfg RuntimeConfig) error {
	for _, ns := range strings.Split(spec.Annotations[criHostNamespacesAnnotation], ",") {
		switch ns {
		case "":
		case "network":
			if cfg.Network != NetworkNone {
				return refuse(`the network of the node in a WPAR; use a host-mode runtime handler, or set network = "none" in the configuration of this one if its pods need no network`)
			}
		default:
			return refuse("the %s namespace of the node in a WPAR; use a host-mode runtime handler", ns)
		}
	}
	return nil
}

func checkHostname(h string) error {
	if h == "" {
		return nil
	}
	ok := len(h) <= 255 && h[0] != '-' && h[0] != '.' && !strings.ContainsFunc(h, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.')
	})
	if !ok {
		return fmt.Errorf("invalid hostname %q", h)
	}
	return nil
}

// checkStanzaPaths refuses paths that cannot be written to /etc/filesystems
// without changing the meaning of the file, and the runtime's own directory.
func checkStanzaPaths(m HostMount) error {
	for _, p := range []string{m.Source, m.Destination} {
		if strings.ContainsFunc(p, func(c rune) bool {
			return c <= ' ' || c == 0x7f || strings.ContainsRune(`:="'*#,\`, c)
		}) {
			return refuse("the path %q in a WPAR mount", p)
		}
	}
	if m.Destination == wparIODir || strings.HasPrefix(m.Destination, wparIODir+"/") {
		return refuse("a mount at or below %s (used by the runtime)", wparIODir)
	}
	return nil
}

// filesystem is one file system of a WPAR.
type filesystem struct {
	dev     string // directory or file of the host
	mount   string // path in the WPAR
	options []string
}

// wparFilesystems returns the file systems of a WPAR in the order in which
// they are to be mounted. The layout is the one mkwpar makes: the root is the
// directory base, and /usr and /opt are the host's, read-only. mounts are the
// container's own, with their mount points as resolved in the image.
func wparFilesystems(base, ioDir string, noSetuid bool, mounts []HostMount) []filesystem {
	shared := mountOptions(true, noSetuid, false)
	fs := []filesystem{
		{base, "/", mountOptions(false, noSetuid, false)},
		{"/usr", "/usr", shared},
		{"/opt", "/opt", shared},
		{"/proc", "/proc", mountOptions(false, false, false)},
		// Read-only, so that the container cannot put a link there which the
		// shim would then follow.
		{ioDir, wparIODir, mountOptions(true, true, true)},
	}
	for _, m := range mounts {
		fs = append(fs, filesystem{m.Source, m.Destination, mountOptions(m.ReadOnly, m.NoSuid, m.NoDev)})
	}
	return fs
}

// stanzas returns the entries for /etc/filesystems. Their type is the name of
// the WPAR: startwpar mounts all file systems of that type, before anything
// runs in the WPAR, and stopwpar unmounts them.
func stanzas(wparName string, fs []filesystem) string {
	var b strings.Builder
	for _, f := range fs {
		mp := strings.TrimSuffix("/wpars/"+wparName+f.mount, "/")
		fmt.Fprintf(&b, "%s:\n", mp)
		for _, kv := range [][2]string{
			{"dev", f.dev},
			{"vfs", "namefs"},
			{"mount", "false"},
			{"type", wparName},
			{"options", strings.Join(f.options, ",")},
			{"account", "false"},
		} {
			fmt.Fprintf(&b, "\t%-15s = %s\n", kv[0], kv[1])
		}
		b.WriteString("\n")
	}
	return b.String()
}

// stanzaMounts returns the mount points of a WPAR in /etc/filesystems.
func stanzaMounts(data, wparName string) []string {
	prefix := "/wpars/" + wparName
	var mounts []string
	for _, line := range strings.Split(data, "\n") {
		if mp, ok := strings.CutSuffix(strings.TrimSpace(line), ":"); ok && (mp == prefix || strings.HasPrefix(mp, prefix+"/")) {
			mounts = append(mounts, mp)
		}
	}
	return mounts
}

// hasStanza reports whether /etc/filesystems has an entry for a mount point.
func hasStanza(data, mountPoint string) bool {
	return slices.ContainsFunc(strings.Split(data, "\n"), func(line string) bool {
		return strings.TrimRight(line, " \t\r") == mountPoint+":"
	})
}

// installedLevels returns the filesets and levels in the output of lslpp -qLc,
// one "fileset:level" per line, as build-wpar-template.sh records them.
func installedLevels(lslpp string) string {
	var levels []string
	for _, line := range strings.Split(lslpp, "\n") {
		if f := strings.Split(line, ":"); len(f) > 2 {
			levels = append(levels, f[1]+":"+f[2])
		}
	}
	return strings.Join(levels, "\n")
}

// withStanzas returns the contents of /etc/filesystems with the entries of the
// WPAR replaced by add, which may be empty.
func withStanzas(data, wparName, add string) string {
	prefix := "/wpars/" + wparName
	var out []string
	skip := false
	for _, line := range strings.Split(strings.TrimRight(data, "\n"), "\n") {
		if line != "" && line[0] != '\t' && line[0] != ' ' && line[0] != '*' {
			skip = strings.HasPrefix(line, prefix+":") || strings.HasPrefix(line, prefix+"/")
		}
		if !skip {
			out = append(out, line)
		}
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = slices.Delete(out, len(out)-1, len(out))
	}
	res := strings.Join(out, "\n") + "\n"
	if add != "" {
		res += "\n" + add
	}
	return res
}

// mountOptions returns the mount(1) options.
func mountOptions(ro, nosuid, nodev bool) []string {
	opts := []string{"rw"}
	if ro {
		opts[0] = "ro"
	}
	if nosuid {
		opts = append(opts, "nosuid")
	}
	if nodev {
		opts = append(opts, "nodev")
	}
	return opts
}

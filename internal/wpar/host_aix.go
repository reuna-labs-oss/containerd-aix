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

package wpar

// hostTask runs a container in host mode (see hostspec.go for the policy).
//
// Layout, all made at Create, before any container process exists:
//
//	base      the directory tree the container sees as "/": a copy of the
//	          WPAR template with the image on top (in /wpool, as the WPAR
//	          fast path does) when a template exists, else the image rootfs.
//	root      <bundle>/hostroot, a namefs view of base carrying the root's
//	          options (ro, nosuid, nodev). The process is chrooted here, so
//	          device nodes and setuid binaries shipped in the image are inert
//	          in the unprivileged tier.
//	root/usr, root/opt   the host's, read-only.
//	root/proc            the host's /proc.
//	root/dev             <bundle>/hostdev: null, zero, random, urandom only.
//	spec mounts          namefs, with their mount points created in base
//	                     (or in hostdev for /dev/...) through resolveInRoot.
//
// Every mount made is recorded, in order, and unmounted in reverse at Delete.
// Facts this relies on that still need checking on AIX: namefs honours nosuid
// and nodev, a namefs view of a namefs view works, and a device node written
// through a read-only or nodev-free namefs mount still opens.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	eventstypes "github.com/containerd/containerd/api/events"
	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/containerd/containerd/v2/core/runtime"
	"github.com/containerd/containerd/v2/pkg/shim"
)

// hostDevices are the only device nodes a host-mode container gets.
var hostDevices = []string{"null", "zero", "random", "urandom"}

type hostTask struct {
	mu sync.Mutex

	id         string
	bundlePath string
	rootdir    string // the bundle rootfs, with the image mounted
	cfg        RuntimeConfig
	plan       *HostPlan

	base   string // see the package comment above
	wpool  string // set when base is a /wpool copy that Delete must remove
	root   string
	devDir string
	mounts []string // mount points made by this task, in order

	stdoutFIFO string
	stderrFIFO string

	pid      uint32
	state    State
	exitCode uint32
	exitedAt time.Time
	waiters  []chan struct{}
}

// hostStateFile is persisted so that what was mounted can be found and
// cleaned up by hand, or by a later reconcile, after a shim crash.
type hostStateFile struct {
	ID     string   `json:"id"`
	Pid    uint32   `json:"pid"`
	Wpool  string   `json:"wpool,omitempty"`
	Mounts []string `json:"mounts"`
}

func newHostTask(id, bundlePath, rootdir string, cfg RuntimeConfig, plan *HostPlan) *hostTask {
	return &hostTask{
		id:         id,
		bundlePath: bundlePath,
		rootdir:    rootdir,
		cfg:        cfg,
		plan:       plan,
		root:       filepath.Join(bundlePath, "hostroot"),
		devDir:     filepath.Join(bundlePath, "hostdev"),
		state:      StateDown,
	}
}

func (t *hostTask) BundlePath() string { return t.bundlePath }

func (t *hostTask) Pid() uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pid
}

func (t *hostTask) CurrentState() State {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state
}

func (t *hostTask) ExitStatus() (uint32, time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.exitCode, t.exitedAt
}

func (t *hostTask) saveState() {
	t.mu.Lock()
	sf := hostStateFile{ID: t.id, Pid: t.pid, Wpool: t.wpool, Mounts: append([]string(nil), t.mounts...)}
	t.mu.Unlock()
	if data, err := json.Marshal(sf); err == nil {
		_ = os.WriteFile(filepath.Join(t.bundlePath, "host-state.json"), data, 0o600)
	}
}

// Create builds the container's root. On error everything made so far is
// undone.
func (t *hostTask) Create(ctx context.Context) (retErr error) {
	defer func() {
		if retErr != nil {
			t.teardown(ctx)
		}
	}()

	if err := t.prepareBase(ctx); err != nil {
		return err
	}
	for _, d := range []string{"usr", "opt", "proc", "dev"} {
		if err := mkdirInRoot(t.base, "/"+d); err != nil {
			return err
		}
	}
	if err := t.prepareDev(); err != nil {
		return err
	}
	// Like runc, create a missing working directory. One under a directory
	// the host shares cannot be created, and exec reports it.
	if _, shared := underHostShared(t.plan.Cwd); !shared && !strings.HasPrefix(t.plan.Cwd, hostDevDir+"/") {
		if err := mkdirInRoot(t.base, t.plan.Cwd); err != nil {
			return fmt.Errorf("create working directory: %w", err)
		}
	}

	p := t.plan
	if err := os.MkdirAll(t.root, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", t.root, err)
	}
	if err := t.mount(t.base, t.root, p.ReadonlyRoot, p.NoSetuid, p.NoDevices, false); err != nil {
		return err
	}
	for _, d := range []string{"/usr", "/opt"} {
		if err := t.mount(d, filepath.Join(t.root, d), true, p.NoSetuid, p.NoDevices, false); err != nil {
			return err
		}
	}
	if err := t.mount("/proc", filepath.Join(t.root, "proc"), false, true, true, false); err != nil {
		return err
	}
	// The nodes in hostdev are the runtime's own, so this mount alone omits
	// nodev. hostdev is root-owned and 0755: the container cannot add nodes.
	if err := t.mount(t.devDir, filepath.Join(t.root, "dev"), false, true, false, true); err != nil {
		return err
	}

	for _, m := range p.Mounts {
		target, err := t.prepareMountPoint(m)
		if err != nil {
			return fmt.Errorf("mount %s: %w", m.Destination, err)
		}
		if err := t.mount(m.Source, target, m.ReadOnly, m.NoSuid, m.NoDev, m.NoExec); err != nil {
			return err
		}
	}
	t.saveState()
	return nil
}

// prepareBase copies the WPAR template and the image into /wpool when the
// template exists, as WPAR.createFast does, so images built for system WPARs
// (which rely on the template for /etc, /var and so on) run unchanged.
func (t *hostTask) prepareBase(ctx context.Context) error {
	if _, err := os.Stat(wparTemplateDir); err != nil {
		t.base = t.rootdir
		return nil
	}
	dir := filepath.Join(wpoolBase, "h"+wparName(t.id))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	t.wpool = dir
	if err := copyRootfs(ctx, wparTemplateDir, dir); err != nil {
		return fmt.Errorf("copy wpar template: %w", err)
	}
	if err := copyRootfs(ctx, t.rootdir, dir); err != nil {
		return fmt.Errorf("copy image rootfs: %w", err)
	}
	// The copy root must be traversable by a non-root container user.
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	t.base = dir
	return nil
}

func (t *hostTask) prepareDev() error {
	if err := os.MkdirAll(t.devDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", t.devDir, err)
	}
	for _, name := range hostDevices {
		var st unix.Stat_t
		if err := unix.Stat("/dev/"+name, &st); err != nil {
			return fmt.Errorf("stat /dev/%s: %w", name, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFCHR {
			return fmt.Errorf("/dev/%s is not a character device", name)
		}
		p := filepath.Join(t.devDir, name)
		if err := unix.Mknod(p, unix.S_IFCHR|0o666, int(st.Rdev)); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("mknod %s: %w", p, err)
		}
		// mknod applies the umask; set the mode explicitly.
		if err := os.Chmod(p, 0o666); err != nil {
			return err
		}
	}
	return nil
}

// prepareMountPoint creates the mount point for m inside the container's
// tree and returns where to mount it. The point is resolved and created in
// base (or in hostdev for /dev/...), never through the root view, so a
// symlink in the image cannot redirect it out of the container.
func (t *hostTask) prepareMountPoint(m HostMount) (string, error) {
	fi, err := os.Stat(m.Source)
	if err != nil {
		return "", err
	}
	tree, rel := t.base, m.Destination
	if r, ok := strings.CutPrefix(m.Destination, hostDevDir+"/"); ok {
		tree, rel = t.devDir, "/"+r
	}
	hostPath, err := resolveInRoot(tree, rel)
	if err != nil {
		return "", err
	}
	if tree == t.base {
		// PlanHost checked the destination as written; a symlink in the
		// image can still lead into a directory the host shares or the
		// runtime owns, so check where it actually resolved.
		inBase := "/" + strings.TrimPrefix(strings.TrimPrefix(hostPath, filepath.Clean(t.base)), "/")
		if sys, ok := underHostShared(inBase); ok {
			return "", fmt.Errorf("%s resolves to %s, below %s: %w", m.Destination, inBase, sys, ErrHostUnsupported)
		}
		if inBase == hostDevDir || strings.HasPrefix(inBase, hostDevDir+"/") || inBase == "/" {
			return "", fmt.Errorf("%s resolves to %s: %w", m.Destination, inBase, ErrHostUnsupported)
		}
	}
	if fi.IsDir() {
		if err := os.MkdirAll(hostPath, 0o755); err != nil {
			return "", err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(hostPath), 0o755); err != nil {
			return "", err
		}
		f, err := os.OpenFile(hostPath, os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return "", err
		}
		f.Close()
	}
	inTree := strings.TrimPrefix(hostPath, filepath.Clean(tree))
	if tree == t.devDir {
		return filepath.Join(t.root, "dev", inTree), nil
	}
	return filepath.Join(t.root, inTree), nil
}

func mkdirInRoot(root, p string) error {
	hp, err := resolveInRoot(root, p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(hp, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", hp, err)
	}
	return nil
}

func (t *hostTask) mount(src, dst string, ro, nosuid, nodev, noexec bool) error {
	roOpt := ""
	if ro {
		roOpt = "ro"
	}
	if err := namefsMountAt(src, dst, roOpt, nosuid, nodev, noexec); err != nil {
		return err
	}
	t.mu.Lock()
	t.mounts = append(t.mounts, dst)
	t.mu.Unlock()
	return nil
}

// Start runs the container process: chrooted into root, with the spec's
// identity, in a new session (so its process group is its own), stdout and
// stderr on containerd's FIFOs and stdin on /dev/null.
func (t *hostTask) Start(ctx context.Context, publisher shim.Publisher, pubCtx context.Context) error {
	p := t.plan
	path, err := lookPathInRoot(t.root, p.Args[0], p.Env, p.Cwd)
	if err != nil {
		return err
	}
	env := p.Env
	if env == nil {
		env = []string{} // a nil Env would hand the shim's own environment on
	}
	// exec.Command would look argv[0] up in the host's PATH; build the Cmd
	// by hand so the path is the one found inside the container.
	cmd := &exec.Cmd{
		Path: path,
		Args: p.Args,
		Env:  env,
		Dir:  p.Cwd,
		SysProcAttr: &syscall.SysProcAttr{
			Chroot: t.root,
			Credential: &syscall.Credential{
				Uid:    p.UID,
				Gid:    p.GID,
				Groups: p.AdditionalGids,
			},
			Setsid: true,
		},
	}
	if t.stdoutFIFO != "" {
		f, err := os.OpenFile(t.stdoutFIFO, os.O_WRONLY, 0)
		if err != nil {
			return fmt.Errorf("open stdout fifo: %w", err)
		}
		defer f.Close()
		cmd.Stdout = f
	}
	if t.stderrFIFO != "" {
		f, err := os.OpenFile(t.stderrFIFO, os.O_WRONLY, 0)
		if err != nil {
			return fmt.Errorf("open stderr fifo: %w", err)
		}
		defer f.Close()
		cmd.Stderr = f
	}
	// Not exec.CommandContext: ttrpc cancels the request context when Start
	// returns, which would kill the container (see WPAR.runProcess).
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", path, err)
	}

	t.mu.Lock()
	t.pid = uint32(cmd.Process.Pid)
	t.state = StateActive
	t.mu.Unlock()
	t.saveState()

	go t.wait(cmd, publisher, pubCtx)
	return nil
}

func (t *hostTask) wait(cmd *exec.Cmd, publisher shim.Publisher, pubCtx context.Context) {
	err := cmd.Wait()
	var exitCode uint32
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				exitCode = uint32(128 + ws.Signal())
			} else {
				exitCode = uint32(exitErr.ExitCode())
			}
		} else {
			exitCode = 255
		}
	}
	// In a container, everything dies with the main process. Host mode has
	// no PID namespace to do that, so kill what is left of the process
	// group. A descendant that started its own session escapes this; WLM
	// class tracking is the planned fix.
	pgid := cmd.Process.Pid
	_ = unix.Kill(-pgid, unix.SIGKILL)

	now := time.Now()
	t.mu.Lock()
	t.state = StateDown
	t.exitCode = exitCode
	if t.exitedAt.IsZero() {
		t.exitedAt = now
	}
	exitedAt, pid, waiters := t.exitedAt, t.pid, t.waiters
	t.waiters = nil
	t.mu.Unlock()

	if publisher != nil {
		_ = publisher.Publish(pubCtx, runtime.TaskExitEventTopic, &eventstypes.TaskExit{
			ContainerID: t.id,
			ID:          t.id,
			Pid:         pid,
			ExitStatus:  exitCode,
			ExitedAt:    timestamppb.New(exitedAt),
		})
	}
	for _, ch := range waiters {
		close(ch)
	}
}

// Kill signals the container. SIGKILL, and any signal with all set, goes to
// the whole process group; other signals go to the main process, as they
// would to a container's PID 1.
func (t *hostTask) Kill(_ context.Context, signal uint32, all bool) error {
	t.mu.Lock()
	pid, state := int(t.pid), t.state
	t.mu.Unlock()
	if state != StateActive || pid == 0 {
		return fmt.Errorf("task %s is not running: %w", t.id, errdefs.ErrNotFound)
	}
	target := pid
	if all || signal == uint32(unix.SIGKILL) {
		target = -pid
	}
	if err := unix.Kill(target, unix.Signal(signal)); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("kill %d: %w", target, err)
	}
	return nil
}

// Delete stops anything still running and removes what Create made. Unlike
// a WPAR there is nothing slow to wait for, so it runs synchronously, which
// also means the kubelet never finds a volume still mounted here.
func (t *hostTask) Delete(ctx context.Context) error {
	t.mu.Lock()
	pid, state := int(t.pid), t.state
	t.mu.Unlock()
	if state == StateActive && pid != 0 {
		_ = unix.Kill(-pid, unix.SIGKILL)
		select {
		case <-t.Wait():
		case <-time.After(10 * time.Second):
			log.G(ctx).WithField("id", t.id).Warn("host task: process did not exit after SIGKILL")
		}
	}
	t.releaseWaiters()
	if err := t.teardown(ctx); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(t.bundlePath, "host-state.json"))
	return nil
}

// teardown unmounts in reverse order and removes the directories Create made.
// It keeps going after a failure, so as much as possible is released, and
// reports the first error. Directories are removed only when every mount
// under them is gone.
func (t *hostTask) teardown(ctx context.Context) error {
	t.mu.Lock()
	mounts := append([]string(nil), t.mounts...)
	t.mu.Unlock()

	var firstErr error
	remaining := []string{}
	for i := len(mounts) - 1; i >= 0; i-- {
		if err := unmount(mounts[i]); err != nil {
			log.G(ctx).WithError(err).WithField("id", t.id).Warn("host task: unmount failed")
			remaining = append([]string{mounts[i]}, remaining...)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	t.mu.Lock()
	t.mounts = remaining
	t.mu.Unlock()
	t.saveState()
	if len(remaining) > 0 {
		return fmt.Errorf("host task %s: %d mounts still in place: %w", t.id, len(remaining), firstErr)
	}

	_ = os.Remove(t.root)
	_ = os.RemoveAll(t.devDir)
	if t.wpool != "" {
		if err := os.RemoveAll(t.wpool); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (t *hostTask) Wait() <-chan struct{} {
	ch := make(chan struct{})
	t.mu.Lock()
	if !t.exitedAt.IsZero() {
		close(ch)
	} else {
		t.waiters = append(t.waiters, ch)
	}
	t.mu.Unlock()
	return ch
}

func (t *hostTask) releaseWaiters() {
	t.mu.Lock()
	waiters := t.waiters
	t.waiters = nil
	t.mu.Unlock()
	for _, ch := range waiters {
		close(ch)
	}
}

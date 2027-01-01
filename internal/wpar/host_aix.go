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
// The record is also kept in the bundle, for the cleanup after a shim that
// died (cleanupDeadHostTask).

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

	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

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

	stdio stdio
	execs execSet
	meter usageMeter

	pid      uint32
	state    State
	exitCode uint32
	exitedAt time.Time
	waiters  []chan struct{}
}

// hostStateFile is persisted so that the next process can clean up after a shim
// that died.
type hostStateFile struct {
	ID     string   `json:"id"`
	Pid    uint32   `json:"pid"`
	Root   string   `json:"root"`
	DevDir string   `json:"dev_dir"`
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

func hostStatePath(bundlePath string) string { return filepath.Join(bundlePath, "host-state.json") }

func (t *hostTask) saveState() error {
	t.mu.Lock()
	sf := hostStateFile{ID: t.id, Pid: t.pid, Root: t.root, DevDir: t.devDir, Wpool: t.wpool, Mounts: append([]string(nil), t.mounts...)}
	t.mu.Unlock()
	data, err := json.Marshal(sf)
	if err != nil {
		return err
	}
	return replaceFile(hostStatePath(t.bundlePath), data)
}

// replaceFile replaces a file as a whole: the shim may die at any time.
func replaceFile(path string, data []byte) error {
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// cleanupDeadHostTask ends a host container whose shim died: it kills the
// processes, which no shim watches any more, and undoes the mounts. found is
// false if the bundle has no host container.
func cleanupDeadHostTask(ctx context.Context, id, bundlePath string) (pid uint32, found bool, err error) {
	data, err := os.ReadFile(hostStatePath(bundlePath))
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, true, err
	}
	var sf hostStateFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return 0, true, fmt.Errorf("parse the state of host task %s: %w", id, err)
	}
	t := newHostTask(id, bundlePath, bundleRootfs(bundlePath), RuntimeConfig{Mode: ModeHost}, nil)
	t.root, t.devDir, t.wpool, t.mounts = sf.Root, sf.DevDir, sf.Wpool, sf.Mounts
	if err := t.teardown(ctx); err != nil {
		return sf.Pid, true, err
	}
	return sf.Pid, true, os.Remove(hostStatePath(bundlePath))
}

// Create builds the container's root. On error everything made so far is
// undone.
func (t *hostTask) Create(ctx context.Context) (retErr error) {
	defer func() {
		if retErr != nil {
			if err := t.teardown(ctx); err != nil {
				log.G(ctx).WithError(err).WithField("id", t.id).Error("host task: cleanup after a failed create")
			}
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
	if err := t.mount(t.base, t.root, p.ReadonlyRoot, p.NoSetuid, p.NoDevices); err != nil {
		return err
	}
	for _, d := range []string{"/usr", "/opt"} {
		if err := t.mount(d, filepath.Join(t.root, d), true, p.NoSetuid, p.NoDevices); err != nil {
			return err
		}
	}
	if err := t.mount("/proc", filepath.Join(t.root, "proc"), false, true, true); err != nil {
		return err
	}
	// The nodes in hostdev are the runtime's own, so this mount alone omits
	// nodev. hostdev is root-owned and 0755: the container cannot add nodes.
	if err := t.mount(t.devDir, filepath.Join(t.root, "dev"), false, true, false); err != nil {
		return err
	}

	for _, m := range p.Mounts {
		target, err := t.prepareMountPoint(m)
		if err != nil {
			return fmt.Errorf("mount %s: %w", m.Destination, err)
		}
		if err := t.mount(m.Source, target, m.ReadOnly, m.NoSuid, m.NoDev); err != nil {
			return err
		}
	}
	return nil
}

// prepareBase copies the WPAR template and the image into /wpool when the
// template exists, as WPAR.createFast does, so images built for system WPARs
// (which rely on the template for /etc, /var and so on) run unchanged.
func (t *hostTask) prepareBase(ctx context.Context) error {
	if ok, err := haveTemplate(ctx); err != nil {
		return err
	} else if !ok {
		t.base = t.rootdir
		return nil
	}
	if err := ensureWpool(ctx); err != nil {
		return err
	}
	dir := filepath.Join(wpoolBase, "h"+wparName(t.id))
	// Record it first, like the mounts: the copy takes seconds.
	t.mu.Lock()
	t.wpool = dir
	t.mu.Unlock()
	if err := t.saveState(); err != nil {
		return fmt.Errorf("record %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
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
	if r, ok := strings.CutPrefix(m.Destination, hostDevDir+"/"); ok {
		rel, err := makeMountPoint(t.devDir, "/"+r, m.Source)
		return filepath.Join(t.root, "dev", rel), err
	}
	rel, err := makeMountPoint(t.base, m.Destination, m.Source)
	if err != nil {
		return "", err
	}
	// PlanHost checked the destination as written; a symlink in the image can
	// still lead into a directory the runtime owns.
	if strings.HasPrefix(rel, hostDevDir+"/") {
		return "", fmt.Errorf("%s resolves to %s: %w", m.Destination, rel, ErrUnsupported)
	}
	return filepath.Join(t.root, rel), nil
}

// makeMountPoint creates the mount point dest in the directory tree of a
// container, a directory or a file like source. It returns its path in the
// tree, with the symlinks of the image resolved.
func makeMountPoint(tree, dest, source string) (string, error) {
	fi, err := os.Stat(source)
	if err != nil {
		return "", err
	}
	tree = filepath.Clean(tree)
	hostPath, err := resolveInRoot(tree, dest)
	if err != nil {
		return "", err
	}
	rel := "/" + strings.TrimPrefix(strings.TrimPrefix(hostPath, tree), "/")
	if sys, ok := underHostShared(rel); ok {
		return "", fmt.Errorf("%s resolves to %s, below %s: %w", dest, rel, sys, ErrUnsupported)
	}
	if rel == "/" || rel == hostDevDir {
		return "", fmt.Errorf("%s resolves to %s: %w", dest, rel, ErrUnsupported)
	}
	if fi.IsDir() {
		return rel, os.MkdirAll(hostPath, 0o755)
	}
	if err := os.MkdirAll(filepath.Dir(hostPath), 0o755); err != nil {
		return "", err
	}
	f, err := os.OpenFile(hostPath, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	return rel, f.Close()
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

func (t *hostTask) mount(src, dst string, ro, nosuid, nodev bool) error {
	// Record the mount first, so that there is never one that cleanup does not
	// know of. teardown skips those which were not made.
	t.mu.Lock()
	t.mounts = append(t.mounts, dst)
	t.mu.Unlock()
	if err := t.saveState(); err != nil {
		return fmt.Errorf("record mount %s: %w", dst, err)
	}
	return namefsMountAt(src, dst, mountOptions(ro, nosuid, nodev)...)
}

// command builds the process of plan p, chrooted into the container's root,
// with the spec's identity, in a new session.
func (t *hostTask) command(p *HostPlan, io stdio) (*exec.Cmd, *stdioFiles, error) {
	path, err := lookPathInRoot(t.root, p.Args[0], p.Env, p.Cwd)
	if err != nil {
		return nil, nil, err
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
	files, err := io.attach(cmd)
	return cmd, files, err
}

// Start runs the container process.
func (t *hostTask) Start(ctx context.Context, publisher shim.Publisher, pubCtx context.Context) error {
	cmd, files, err := t.command(t.plan, t.stdio)
	if err != nil {
		return err
	}
	// Not exec.CommandContext: ttrpc cancels the request context when Start
	// returns, which would kill the container (see WPAR.runProcess).
	err = cmd.Start()
	files.afterStart()
	if err != nil {
		files.afterExit()
		return fmt.Errorf("start %s: %w", cmd.Path, err)
	}

	t.mu.Lock()
	t.pid = uint32(cmd.Process.Pid)
	t.state = StateActive
	t.mu.Unlock()
	if err := t.saveState(); err != nil {
		log.G(ctx).WithError(err).WithField("id", t.id).Error("host task: cannot record the process")
	}

	go func() {
		err := cmd.Wait()
		files.afterExit()
		t.exited(err, publisher, pubCtx)
	}()
	return nil
}

func (t *hostTask) exited(waitErr error, publisher shim.Publisher, pubCtx context.Context) {
	exitCode := exitStatus(waitErr)
	// In a container, everything dies with the main process. Host mode has
	// no PID namespace to do that, so kill what is left.
	if err := killAllWithRoot(t.root, 10*time.Second); err != nil {
		log.G(pubCtx).WithError(err).WithField("id", t.id).Error("host task: processes left behind")
	}
	t.execs.waitAll(10 * time.Second)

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

	publishExit(pubCtx, publisher, t.id, t.id, pid, exitCode, exitedAt)
	for _, ch := range waiters {
		close(ch)
	}
}

// Exec prepares another process in the container.
func (t *hostTask) Exec(execID string, proc *specs.Process, io stdio) error {
	plan, err := PlanHostExec(proc, t.plan, t.cfg)
	if err != nil {
		return err
	}
	return t.execs.add(&execProcess{
		containerID: t.id,
		execID:      execID,
		stdio:       io,
		command:     func() (*exec.Cmd, *stdioFiles, error) { return t.command(plan, io) },
		// The process leads a session and process group of its own.
		signal: func(_ context.Context, pid int, sig unix.Signal) error { return unix.Kill(-pid, sig) },
	})
}

func (t *hostTask) Execs() *execSet { return &t.execs }

func (t *hostTask) CloseStdin() { t.stdio.input.close() }

// Pids returns all processes of the container.
func (t *hostTask) Pids() ([]int, error) { return pidsWithRoot(t.root) }

// Usage returns what the container uses.
func (t *hostTask) Usage() (containerUsage, error) {
	pids, err := t.Pids()
	if err != nil {
		return containerUsage{}, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.meter.read(pids), nil
}

// Kill signals the container. SIGKILL, and any signal with all set, goes to
// every process; other signals go to the main process, as they would to a
// container's PID 1.
func (t *hostTask) Kill(_ context.Context, signal uint32, all bool) error {
	t.mu.Lock()
	pid, state := int(t.pid), t.state
	t.mu.Unlock()
	if state != StateActive || pid == 0 {
		return fmt.Errorf("task %s is not running: %w", t.id, errdefs.ErrNotFound)
	}
	targets := []int{pid}
	if all || signal == sigKILL {
		pids, err := t.Pids()
		if err != nil {
			return err
		}
		targets = append(targets, pids...)
	}
	for i, target := range targets {
		if i > 0 && target == pid {
			continue
		}
		if err := unix.Kill(target, unix.Signal(signal)); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("kill %d: %w", target, err)
		}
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
		_ = unix.Kill(pid, unix.SIGKILL)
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
	_ = os.Remove(hostStatePath(t.bundlePath))
	return nil
}

// teardown kills what still runs in the container, unmounts in reverse order
// and removes the directories Create made. It keeps going after a failure, so
// as much as possible is released, and reports the first error. Directories are
// removed only when every mount under them is gone: removing one with a volume
// mounted in it would delete the volume's data.
func (t *hostTask) teardown(ctx context.Context) error {
	t.mu.Lock()
	mounts := append([]string(nil), t.mounts...)
	t.mu.Unlock()

	if t.wpool != "" {
		if err := endPartitionCommands(filepath.Base(t.wpool)); err != nil {
			return fmt.Errorf("host task %s: %w", t.id, err)
		}
	}
	mounted, err := mountPoints()
	if err != nil {
		return fmt.Errorf("host task %s: %w", t.id, err)
	}
	// Without the mount, root is an ordinary empty directory.
	if mounted[t.root] {
		if err := killAllWithRoot(t.root, 10*time.Second); err != nil {
			return fmt.Errorf("host task %s: %w", t.id, err)
		}
	}

	var firstErr error
	remaining := []string{}
	for i := len(mounts) - 1; i >= 0; i-- {
		if !mounted[mounts[i]] {
			continue
		}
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
	if len(remaining) > 0 {
		_ = t.saveState()
		return fmt.Errorf("host task %s: %d mounts still in place: %w", t.id, len(remaining), firstErr)
	}

	_ = os.Remove(t.root)
	if t.wpool != "" {
		firstErr = ensureWpool(ctx)
	}
	for _, dir := range []string{t.devDir, t.wpool} {
		if dir == "" {
			continue
		}
		if err := removeTree(dir); err != nil && firstErr == nil {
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

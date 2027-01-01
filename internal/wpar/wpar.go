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

// Package wpar implements a containerd shim runtime for AIX Workload Partitions
// (WPARs). WPARs are AIX's native lightweight isolation primitive, analogous to
// Linux containers. This package provides the low-level lifecycle operations by
// shelling out to the standard AIX WPAR management tools:
//
//	mkwpar    – create a new WPAR
//	startwpar – start a previously created WPAR
//	stopwpar  – stop a running WPAR
//	rmwpar    – destroy a WPAR
//	lswpar    – query WPAR state
//
// Process execution inside WPARs uses clogin(1).
package wpar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/moby/sys/mountinfo"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/pkg/shim"
)

// State represents the lifecycle state of a WPAR as reported by lswpar.
type State int

const (
	StateUnknown State = iota
	StateActive        // lswpar "A" – running
	StateDown          // lswpar "D" – stopped / defined but not running
)

// String returns the lswpar status letter.
func (s State) String() string {
	switch s {
	case StateActive:
		return "A"
	case StateDown:
		return "D"
	default:
		return "?"
	}
}

// wparStateFile is a small JSON blob persisted in the OCI bundle, so that the
// next process can clean up after a shim that died.
type wparStateFile struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Pid      uint32    `json:"pid"`
	ExitCode uint32    `json:"exit_code"`
	ExitedAt time.Time `json:"exited_at,omitempty"`
	// RootDir is the directory we unpacked the image into.
	RootDir string `json:"root_dir,omitempty"`
	// Wpool is the log=NULL copy directory (/wpool/NAME) used by fast-clone.
	Wpool string `json:"wpool,omitempty"`
}

// WPAR represents a single managed AIX Workload Partition.
type WPAR struct {
	mu sync.Mutex

	// cmdMu serialises WPAR management commands (stopwpar, rmwpar).
	// Kill acquires it for the duration of stopwpar; Delete acquires it
	// before starting rmwpar -F.  waitForProcess waits for cmdMu to drain
	// (by acquiring+releasing) before publishing TaskExit, so containerd
	// cannot call Delete until any in-flight stopwpar has returned.
	cmdMu sync.Mutex

	id         string // containerd task ID
	name       string // AIX WPAR name (max 25 chars, derived from id)
	bundlePath string
	rootdir    string
	// wpool is the log=NULL copy directory used by the fast-clone path
	// (/wpool/NAME).  Empty on the slow path.
	wpool string

	pid      uint32
	state    State
	exitCode uint32
	exitedAt time.Time

	// signalSent is the last signal Kill delivered to the container. clogin
	// does not report which signal ended the process; see signalledExitCode.
	signalSent uint32

	// teardownDone is closed when the background teardown that Delete starts
	// has finished. The service keeps the shim alive until then.
	teardownDone chan struct{}

	waiters []chan struct{} // closed when the WPAR transitions to StateDown

	plan  *WPARPlan
	stdio stdio
	execs execSet
	meter usageMeter
}

// wparName derives a valid AIX WPAR name from a containerd task ID.
//
// AIX WPAR names must be ≤25 characters (not 31 as the mkwpar man page implies
// for some fields — 0960-347 fires at 26). They may contain [a-zA-Z0-9_-] but
// must not start with a digit. We prefix a letter to handle hex IDs that start
// with a digit, then use the last 24 characters of the sanitised ID to
// maximise uniqueness.
func wparName(id string) string {
	// Sanitise: replace non-[a-zA-Z0-9_-] with underscores.
	var b strings.Builder
	for _, c := range id {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteRune(c)
		} else {
			b.WriteRune('_')
		}
	}
	s := b.String()

	// Ensure the first character is a letter by prefixing "w".
	// Total budget: 25 chars. Prefix "w" + up to 24 chars from the end.
	const maxLen = 25
	const prefix = "w"
	tail := s
	if len(tail) > maxLen-len(prefix) {
		tail = tail[len(tail)-(maxLen-len(prefix)):]
	}
	return prefix + tail
}

// statePath returns the path to the persisted state JSON file.
func statePath(bundlePath string) string {
	return filepath.Join(bundlePath, "wpar-state.json")
}

// NewWPAR constructs a WPAR object from scratch (Create path).
func NewWPAR(id, bundlePath, rootdir string, plan *WPARPlan) *WPAR {
	return &WPAR{
		id:         id,
		name:       wparName(id),
		bundlePath: bundlePath,
		rootdir:    rootdir,
		plan:       plan,
		state:      StateDown,
	}
}

// ID returns the containerd task ID.
func (w *WPAR) ID() string { return w.id }

// Name returns the AIX WPAR name.
func (w *WPAR) Name() string { return w.name }

// Pid returns the stub PID used to represent this WPAR to containerd.
func (w *WPAR) Pid() uint32 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pid
}

// CurrentState returns the current lifecycle state.
func (w *WPAR) CurrentState() State {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state
}

// ExitStatus returns the exit code and exit time (only valid after the WPAR has stopped).
func (w *WPAR) ExitStatus() (uint32, time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.exitCode, w.exitedAt
}

// saveState persists the current state to disk.
// Caller must not hold w.mu.
func (w *WPAR) saveState() error {
	w.mu.Lock()
	sf := wparStateFile{
		ID:       w.id,
		Name:     w.name,
		Pid:      w.pid,
		ExitCode: w.exitCode,
		ExitedAt: w.exitedAt,
		RootDir:  w.rootdir,
		Wpool:    w.wpool,
	}
	w.mu.Unlock()

	data, err := json.Marshal(sf)
	if err != nil {
		return err
	}
	return replaceFile(statePath(w.bundlePath), data)
}

// wparTemplateDir holds the template, a populated WPAR root made by
// contrib/aix/build-wpar-template.sh, and wparTemplateLevel the level of AIX it
// was made from.
const (
	wparTemplateDir   = "/wpars/.template"
	wparTemplateLevel = wparTemplateDir + ".level"
)

// wpoolBase holds the copies of the template. The script above makes it a file
// system without a log, where copying is faster.
const wpoolBase = "/wpool"

var wpoolMu sync.Mutex

// ensureWpool mounts the file system for wpoolBase if there is one that is not
// mounted. Without a log it needs a repair after a crash of the host, so AIX
// does not mount it at boot. Using the directory below it instead would fill the
// root file system of the host.
func ensureWpool(ctx context.Context) error {
	wpoolMu.Lock()
	defer wpoolMu.Unlock()
	data, err := os.ReadFile(etcFilesystems)
	if err != nil {
		return err
	}
	if !hasStanza(string(data), wpoolBase) {
		return nil
	}
	unlock, err := lockWPAR(wpoolBase) // against other shims
	if err != nil {
		return err
	}
	defer unlock()
	if mounted, err := mountPoints(); err != nil || mounted[wpoolBase] {
		return err
	}
	if runHostCmd("mount", wpoolBase) == nil {
		return nil
	}
	log.G(ctx).Warnf("wpar: %s cannot be mounted; repairing it", wpoolBase)
	fsckErr := runHostCmd("fsck", "-y", wpoolBase)
	if err := runHostCmd("mount", wpoolBase); err != nil {
		return errors.Join(err, fsckErr)
	}
	return nil
}

// haveTemplate reports whether there is a usable template. The /usr of a WPAR
// is the one of the host, so a root from another level of AIX does not fit it.
func haveTemplate(ctx context.Context) (bool, error) {
	if _, err := os.Stat(wparTemplateDir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	want, err := os.ReadFile(wparTemplateLevel)
	if errors.Is(err, os.ErrNotExist) {
		log.G(ctx).Warnf("wpar: %s does not say which level of AIX %s is from; rebuild it with build-wpar-template.sh", wparTemplateLevel, wparTemplateDir)
		return true, nil
	}
	if err != nil {
		return false, err
	}
	cmd := localNames(exec.CommandContext(ctx, "lslpp", "-qLc", "bos.rte", "bos.mp64"))
	cmd.Dir = "/"
	out, err := cmd.Output()
	if err != nil {
		return false, fmt.Errorf("lslpp: %w", err)
	}
	if got := installedLevels(string(out)); got != strings.TrimSpace(string(want)) {
		return false, fmt.Errorf("the WPAR template is from another level of AIX (%q, the host has %q); rebuild it with build-wpar-template.sh", strings.TrimSpace(string(want)), got)
	}
	return true, nil
}

// Create allocates the WPAR.
//
// With a template, a copy of it in /wpool becomes the root, and "mkwpar -p"
// only registers the WPAR with the file systems in /etc/filesystems. Without
// one, mkwpar populates the root, which takes minutes.
//
// mkwpar constraints:
//   - The -d base directory must be empty; mkwpar creates it itself.
//   - The parent of -d must exist with mode 0700.
//   - WPAR names are at most 25 bytes and must not start with a digit.
//   - -N is the network flag, not "don't start"; mkwpar only starts with -s.
//   - -M flags must be separate words: "-M" "directory=/" "vfs=directory".
func (w *WPAR) Create(ctx context.Context) (retErr error) {
	w.mu.Lock()
	if w.state != StateDown {
		w.mu.Unlock()
		return fmt.Errorf("wpar %s is not in down state (state=%s)", w.name, w.state)
	}
	w.mu.Unlock()

	template, err := haveTemplate(ctx)
	if err != nil {
		return err
	}
	if err := os.MkdirAll("/wpars", 0o700); err != nil {
		return fmt.Errorf("create /wpars: %w", err)
	}
	if err := os.MkdirAll(w.ioDir(), 0o700); err != nil {
		return err
	}
	baseDir := "/wpars/" + w.name
	if template {
		if err := ensureWpool(ctx); err != nil {
			return err
		}
		baseDir = wpoolBase + "/" + w.name
		w.mu.Lock()
		w.wpool = baseDir
		w.mu.Unlock()
	}
	// From here on there is something to clean up, for Stop too.
	if err := w.saveState(); err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			if err := removeWPAR(ctx, w.name, w.wpool); err != nil {
				log.G(ctx).WithError(err).Error("wpar: cleanup after a failed create")
			}
		}
	}()

	if template {
		if err := os.MkdirAll(baseDir, 0o755); err != nil {
			return fmt.Errorf("create wpool dir %s: %w", baseDir, err)
		}
	}
	args := []string{"-n", w.name}
	if w.plan.Hostname != "" {
		args = append(args, "-h", w.plan.Hostname)
	}
	if attrs := w.plan.Limits.wparAttributes(runtime.NumCPU()); attrs != nil {
		args = append(append(args, "-R"), attrs...)
	}
	if template {
		if err := copyRootfs(ctx, wparTemplateDir, baseDir); err != nil {
			return fmt.Errorf("copy wpar template: %w", err)
		}
		// mkwpar -p mounts the root to look at it, but does not make the
		// mount point.
		if err := os.MkdirAll("/wpars/"+w.name, 0o700); err != nil {
			return err
		}
		args = append(args, "-p", w.name)
	} else {
		args = append(args, "-d", baseDir)
		for _, dir := range []string{"/", "/home", "/tmp", "/var"} {
			// By default mkwpar makes logical volumes in rootvg for the last
			// three, mounted over what the image has there.
			args = append(args, "-M", "directory="+dir, "vfs=directory")
		}
		if err := runCmdAt(ctx, "/", "mkwpar", args...); err != nil {
			return fmt.Errorf("mkwpar: %w", err)
		}
	}
	if err := copyRootfs(ctx, w.rootdir, baseDir); err != nil {
		return fmt.Errorf("copy image rootfs: %w", err)
	}

	if err := mkdirInRoot(baseDir, wparIODir); err != nil {
		return err
	}
	// Like runc, create a missing working directory.
	if cwd := w.plan.Process.Cwd; cwd != "" {
		if _, shared := underHostShared(cwd); !shared {
			if err := mkdirInRoot(baseDir, cwd); err != nil {
				return fmt.Errorf("create working directory: %w", err)
			}
		}
	}
	mounts := slices.Clone(w.plan.Mounts)
	for i, m := range mounts {
		rel, err := makeMountPoint(baseDir, m.Destination, m.Source)
		if err != nil {
			return fmt.Errorf("mount %s: %w", m.Destination, err)
		}
		mounts[i].Destination = rel
		// The image decides where its links lead.
		if err := checkStanzaPaths(mounts[i]); err != nil {
			return err
		}
	}
	fs := stanzas(w.name, wparFilesystems(baseDir, w.ioDir(), w.plan.NoSetuid, mounts))
	if err := setFilesystems(w.name, fs); err != nil {
		return err
	}
	if template {
		if err := runCmdAt(ctx, "/", "mkwpar", args...); err != nil {
			return fmt.Errorf("mkwpar -p: %w", err)
		}
	}
	return w.saveState()
}

// ioDir holds the FIFOs for the input of the WPAR's processes.
func (w *WPAR) ioDir() string { return filepath.Join(w.bundlePath, "wpar-io") }

const etcFilesystems = "/etc/filesystems"

// setFilesystems replaces the entries of a WPAR in /etc/filesystems.
func setFilesystems(wparName, add string) error {
	return modifyFilesystemsAtomic(func(data []byte) ([]byte, error) {
		return []byte(withStanzas(string(data), wparName, add)), nil
	})
}

// modifyFilesystemsAtomic acquires a POSIX write lock on etcFilesystems+".lck"
// (created once, never deleted), reads etcFilesystems, calls fn, and writes
// the result back via an atomic rename.  The lock is released when the
// returned file descriptor is closed (or the process exits).
func modifyFilesystemsAtomic(fn func([]byte) ([]byte, error)) error {
	const lockPath = etcFilesystems + ".lck"

	// Open (or create) the companion lock file.  We never delete it so that
	// processes that already hold an fd to it don't lose their lock.
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open /etc/filesystems lock file: %w", err)
	}
	defer lf.Close()

	// F_SETLKW: blocking exclusive write lock; kernel releases on process exit.
	lk := unix.Flock_t{
		Type:   unix.F_WRLCK,
		Whence: int16(0), // SEEK_SET
		Start:  0,
		Len:    0, // entire file
	}
	if err := unix.FcntlFlock(lf.Fd(), unix.F_SETLKW, &lk); err != nil {
		return fmt.Errorf("lock /etc/filesystems: %w", err)
	}

	data, err := os.ReadFile(etcFilesystems)
	if err != nil {
		return fmt.Errorf("read %s: %w", etcFilesystems, err)
	}

	newData, err := fn(data)
	if err != nil {
		return err
	}
	if bytes.Equal(newData, data) {
		return nil
	}

	// Preserve the original mode (AIX ships /etc/filesystems as 0664).
	fi, err := os.Stat(etcFilesystems)
	mode := os.FileMode(0664)
	if err == nil {
		mode = fi.Mode().Perm()
	}

	tmp := etcFilesystems + ".tmp"
	if err := os.WriteFile(tmp, newData, mode); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	// WriteFile's mode is subject to the umask, which would drop group write.
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, etcFilesystems); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s -> %s: %w", tmp, etcFilesystems, err)
	}
	return nil
}

// copyRootfs copies src into dst using "pax -rw -pe" (preserving metadata).
func copyRootfs(ctx context.Context, src, dst string) error {
	// pax -rw -pe . <dst> (run from src)
	cmd := exec.CommandContext(ctx, "pax", "-rw", "-pe", ".", dst)
	cmd.Dir = src
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		// pax complains about each file, for example when the disk is full.
		lines := strings.SplitAfterN(out.String(), "\n", 6)
		return fmt.Errorf("pax -rw -pe . %s: %w\n%s", dst, err, strings.Join(lines[:min(len(lines), 5)], ""))
	}
	return nil
}

// Start activates the WPAR via startwpar, then launches the container process
// via clogin(1) inside the running WPAR.
func (w *WPAR) Start(ctx context.Context, publisher shim.Publisher, pubCtx context.Context) error {
	if err := runCmdAt(ctx, "/", "startwpar", w.name); err != nil {
		return fmt.Errorf("startwpar: %w", err)
	}
	w.mu.Lock()
	w.state = StateActive
	w.mu.Unlock()
	if err := w.saveState(); err != nil {
		return err
	}
	// startwpar reports a file system that it could not mount, and succeeds.
	// Without this check the container would write its data to the image.
	if err := w.checkMounts(); err != nil {
		return err
	}

	cmd, files, err := w.command(w.plan.Process, w.stdio, "init")
	if err != nil {
		return err
	}
	err = cmd.Start()
	files.afterStart()
	if err != nil {
		files.afterExit()
		return fmt.Errorf("clogin: %w", err)
	}
	// Set before waiting: a short-lived container may exit, and publish its
	// TaskExit with this PID, before Start gets to record it.
	w.mu.Lock()
	w.pid = uint32(cmd.Process.Pid)
	w.mu.Unlock()
	go func() {
		err := cmd.Wait()
		files.afterExit()
		w.exited(err, publisher, pubCtx)
	}()
	return w.saveState()
}

func (w *WPAR) checkMounts() error {
	mounted, err := mountPoints()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(etcFilesystems)
	if err != nil {
		return err
	}
	for _, mp := range stanzaMounts(string(data), w.name) {
		if !mounted[mp] {
			return fmt.Errorf("startwpar did not mount %s", mp)
		}
	}
	return nil
}

// command returns the command that runs proc inside the WPAR, connected to
// streams. Its PID is the one of clogin.
//
// clogin quirks:
//   - "clogin NAME CMD": it joins all arguments into one string and passes it
//     to a shell, so every argument must be shell-quoted.
//   - The process must NOT be started with exec.CommandContext because ttrpc
//     cancels the request context as soon as the Start handler returns, which
//     would deliver SIGKILL to clogin immediately.
//   - stdin does not pass through (the program inside gets EBADF), and the
//     stderr of a program that ends soon is lost more often than not. So each
//     stream takes a FIFO in the WPAR; see feedStdin and relayOutput. What
//     clogin writes itself still goes to containerd directly.
//   - clogin passes the exit code through; for signal death see
//     signalledExitCode.
func (w *WPAR) command(proc *specs.Process, streams stdio, id string) (_ *exec.Cmd, _ *stdioFiles, retErr error) {
	input := streams.input
	streams.input = nil
	cmd := localNames(exec.Command("clogin", w.name)) //nolint:gosec
	cmd.Dir = "/"
	files, err := streams.attach(cmd)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if retErr != nil {
			files.afterExit()
		}
	}()

	// The redirections come first, to catch the shell's own messages too.
	shellCmd := "exec"
	// redirect adds a FIFO for a stream and returns its path for this process:
	// a FIFO only connects processes that open it by the same mount.
	redirect := func(op, stream string) (string, error) {
		name := stream + "-" + id
		path := filepath.Join(w.ioDir(), name)
		if err := unix.Mkfifo(path, 0o600); err != nil {
			return "", fmt.Errorf("create the %s fifo: %w", stream, err)
		}
		files.onExit = append(files.onExit, func() { _ = os.Remove(path) })
		shellCmd += " " + op + " " + shellQuote(wparIODir+"/"+name)
		return filepath.Join("/wpars", w.name, wparIODir, name), nil
	}
	for _, o := range []struct{ op, stream, dst string }{{">", "stdout", streams.stdout}, {"2>", "stderr", streams.stderr}} {
		if o.dst == "" {
			continue
		}
		src, err := redirect(o.op, o.stream)
		if err != nil {
			return nil, nil, err
		}
		finish, err := relayOutput(src, o.dst)
		if err != nil {
			return nil, nil, fmt.Errorf("relay %s: %w", o.stream, err)
		}
		files.onExit = append(files.onExit, finish)
	}
	if input != nil {
		dst, err := redirect("<", "stdin")
		if err != nil {
			return nil, nil, err
		}
		ended := make(chan struct{})
		files.onExit = append(files.onExit, func() {
			close(ended)
			input.close()
		})
		go feedStdin(input, dst, ended)
	} else {
		shellCmd += " < /dev/null"
	}
	cmd.Args = append(cmd.Args, shellCmd+"; "+cloginCommand(proc))
	return cmd, files, nil
}

// relayOutput copies what processes write to the FIFO src to containerd's FIFO
// dst, which must have a reader. finish ends that after the process has ended.
// It first passes on what is still in the FIFO, but does not wait for processes
// left in the background that have it open.
func relayOutput(src, dst string) (finish func(), err error) {
	in, err := os.OpenFile(src, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	// Until there is a writer, reading would report the end.
	keeper, err := os.OpenFile(src, os.O_WRONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		in.Close()
		return nil, err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY, 0)
	if err != nil {
		in.Close()
		keeper.Close()
		return nil, err
	}
	done := make(chan struct{})
	ended := make(chan struct{})
	go func() {
		defer close(done)
		defer in.Close()
		defer out.Close()
		_, err := io.Copy(out, in)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return
		}
		<-ended
		buf := make([]byte, 32<<10)
		for total := 0; total < 1<<20; { // more than a FIFO holds
			_ = in.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, err := in.Read(buf)
			if n > 0 {
				if _, err := out.Write(buf[:n]); err != nil {
					return
				}
				total += n
			}
			if err != nil {
				return
			}
		}
	}()
	return func() {
		keeper.Close()
		// Interrupt the copying, which goes on if there are other writers.
		if err := in.SetReadDeadline(time.Now()); err != nil && !errors.Is(err, os.ErrClosed) {
			log.L.WithError(err).Error("wpar: end the relay of the output")
		}
		close(ended)
		<-done
	}, nil
}

// feedStdin copies input to the FIFO dst, which the process in the WPAR reads,
// until either side closes.
func feedStdin(input *stdinSource, dst string, ended <-chan struct{}) {
	for {
		// Opening fails until the process has opened its end.
		out, err := os.OpenFile(dst, os.O_WRONLY|unix.O_NONBLOCK, 0)
		if err == nil {
			input.copyTo(out)
			return
		}
		select {
		case <-ended:
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// exited records the end of the container's process and reports it.
func (w *WPAR) exited(waitErr error, publisher shim.Publisher, pubCtx context.Context) {
	now := time.Now()
	w.mu.Lock()
	exitCode := signalledExitCode(exitStatus(waitErr), w.signalSent)
	w.state = StateDown
	w.exitCode = exitCode
	if w.exitedAt.IsZero() {
		w.exitedAt = now
	}
	exitedAt, pid, waiters := w.exitedAt, w.pid, w.waiters
	w.waiters = nil
	w.mu.Unlock()

	if err := w.saveState(); err != nil {
		log.G(pubCtx).WithError(err).WithField("id", w.id).Error("wpar: cannot record the exit")
	}

	// Wait for any in-flight Kill (stopwpar) to finish before publishing
	// TaskExit.  Without this, containerd receives TaskExit while stopwpar is
	// still running, calls Delete immediately, and Delete's rmwpar -F collides
	// with the in-flight stopwpar ("wparlockctl failed, rc 2").
	// cmdMu is held by Kill for the duration of stopwpar; acquiring it here
	// guarantees stopwpar has returned before TaskExit is published.
	w.cmdMu.Lock()
	w.cmdMu.Unlock() //nolint:staticcheck // intentional drain

	// Publish the TaskExit event. Without this, ctr run never returns and
	// CRI never learns that the container exited.
	publishExit(pubCtx, publisher, w.id, w.id, pid, exitCode, exitedAt)
	for _, ch := range waiters {
		close(ch)
	}
}

// Exec prepares another process in the WPAR.
func (w *WPAR) Exec(execID string, proc *specs.Process, io stdio) error {
	if err := PlanWPARExec(proc, w.plan); err != nil {
		return err
	}
	return w.execs.add(&execProcess{
		containerID: w.id,
		execID:      execID,
		stdio:       io,
		command: func() (*exec.Cmd, *stdioFiles, error) {
			return w.command(proc, io, execID)
		},
		signal: func(ctx context.Context, cloginPid int, sig unix.Signal) error {
			pid, err := findContainerProcess(ctx, cloginPid)
			if err != nil {
				return fmt.Errorf("signal %d for exec %s: %w", sig, execID, err)
			}
			return unix.Kill(pid, sig)
		},
		fixStatus: signalledExitCode,
	})
}

func (w *WPAR) Execs() *execSet { return &w.execs }

func (w *WPAR) CloseStdin() { w.stdio.input.close() }

// Pids returns all processes of the WPAR, its system processes included.
func (w *WPAR) Pids() ([]int, error) { return pidsWithRoot("/wpars/" + w.name) }

// Usage returns what the WPAR uses, its system processes included.
func (w *WPAR) Usage() (containerUsage, error) {
	pids, err := w.Pids()
	if err != nil {
		return containerUsage{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	u := w.meter.read(pids)
	u.memoryLimit = uint64(w.plan.Limits.memory)
	return u, nil
}

// releaseWaiters unblocks any goroutines blocked in Wait(). It is called
// during Delete for tasks that were never started (state never reached
// StateActive, so waitForProcess never ran).
func (w *WPAR) releaseWaiters() {
	w.mu.Lock()
	waiters := w.waiters
	w.waiters = nil
	w.mu.Unlock()
	for _, ch := range waiters {
		close(ch)
	}
}

// Kill sends a signal to the container.
//
// SIGKILL force-stops the whole partition with stopwpar -F. Every other signal,
// SIGTERM included, goes to the container's main process, as it would to a
// container's PID 1 on Linux: the process can handle it, choose its own exit
// code, and Kill returns at once, so that the caller's grace period and its
// escalation to SIGKILL work.
//
// The process is looked up below clogin, whose own PID is the task PID. A
// signal sent to clogin itself would kill clogin and leave the container
// running. If the process cannot be identified, SIGTERM falls back to a
// graceful stopwpar and other signals fail.
//
// cmdMu serialises WPAR management commands so that a concurrent Delete cannot
// start rmwpar -F while stopwpar is still running (which causes "wparlockctl
// failed, rc 2").  waitForProcess waits for cmdMu before publishing TaskExit,
// ensuring containerd cannot call Delete until stopwpar has returned.
func (w *WPAR) Kill(ctx context.Context, signal uint32, all bool) error {
	w.mu.Lock()
	state, name, cloginPid := w.state, w.name, int(w.pid)
	w.mu.Unlock()

	if state != StateActive {
		return errdefs.ErrNotFound
	}

	if signal == sigKILL {
		return w.stopWPAR(ctx, signal, "-F", name)
	}

	pid, err := findContainerProcess(ctx, cloginPid)
	if err != nil {
		if signal != sigTERM {
			return fmt.Errorf("signal %d for WPAR %s: %w", signal, name, err)
		}
		log.G(ctx).WithError(err).Warn("wpar: container process not found; stopping the whole WPAR")
		return w.stopWPAR(ctx, signal, name)
	}
	prev := w.recordSignal(signal)
	if err := unix.Kill(pid, unix.Signal(signal)); err != nil {
		w.recordSignal(prev)
		if errors.Is(err, unix.ESRCH) {
			return errdefs.ErrNotFound
		}
		return fmt.Errorf("signal %d for pid %d: %w", signal, pid, err)
	}
	return nil
}

// recordSignal stores the signal about to be sent and returns the previous one.
func (w *WPAR) recordSignal(signal uint32) uint32 {
	w.mu.Lock()
	defer w.mu.Unlock()
	prev := w.signalSent
	w.signalSent = signal
	return prev
}

// stopWPAR runs stopwpar under cmdMu. It is not tied to the request's context:
// killing stopwpar halfway leaves the WPAR in a transitional state.
func (w *WPAR) stopWPAR(ctx context.Context, signal uint32, args ...string) error {
	w.cmdMu.Lock()
	defer w.cmdMu.Unlock()
	w.recordSignal(signal)
	return runCmdDetached(ctx, "stopwpar", args...)
}

// findContainerProcess returns the global PID of the container's main process.
func findContainerProcess(ctx context.Context, cloginPid int) (int, error) {
	if cloginPid == 0 {
		return 0, errors.New("container has no process")
	}
	out, err := exec.CommandContext(ctx, "/usr/bin/ps", "-A", "-o", "pid=", "-o", "ppid=", "-o", "comm=").Output()
	if err != nil {
		return 0, fmt.Errorf("ps: %w", err)
	}
	pid, ok := containerProcess(parsePS(string(out)), cloginPid)
	if !ok {
		return 0, fmt.Errorf("no container process found below clogin (pid %d)", cloginPid)
	}
	return pid, nil
}

// Delete destroys the WPAR asynchronously, so that it returns before CRI's 10 s
// RPC deadline. The persisted state remains until the end, for Stop.
func (w *WPAR) Delete(ctx context.Context) error {
	done := make(chan struct{})
	w.mu.Lock()
	name, wpoolDir := w.name, w.wpool
	w.teardownDone = done
	w.mu.Unlock()

	// Release any waiters blocked in Wait() so they don't leak goroutines.
	w.releaseWaiters()

	go func() {
		defer close(done)
		bgCtx := context.WithoutCancel(ctx)
		// Kill's stopwpar must not run at the same time.
		w.cmdMu.Lock()
		defer w.cmdMu.Unlock()
		if err := removeWPAR(bgCtx, name, wpoolDir); err != nil {
			log.G(bgCtx).WithError(err).WithField("id", w.id).Error("wpar: removal failed")
			return
		}
		_ = os.Remove(statePath(w.bundlePath))
	}()
	return nil
}

// removeWPAR stops and removes a WPAR, if it exists, and what rmwpar leaves
// behind: the entries in /etc/filesystems, the base directory and the copy of
// the template (wpoolDir may be empty).
//
// rmwpar deletes the files of the WPAR, so it only runs when the volumes of the
// container are unmounted; the same goes for the removal of the directories.
//
// containerd may run the cleanup for a dead shim while the shim, which answers
// Delete at once, is still at it. The one that comes second waits, and finds
// nothing to do.
func removeWPAR(ctx context.Context, name, wpoolDir string) error {
	unlock, err := lockWPAR(name)
	if err != nil {
		return err
	}
	defer unlock()
	if err := endPartitionCommands(name); err != nil {
		return err
	}
	baseDir := "/wpars/" + name
	if _, err := lswparState(name); err == nil {
		if mounted, err := pathHasMounts(baseDir); err != nil {
			return err
		} else if mounted {
			if err := runCmdDetached(ctx, "stopwpar", "-F", name); err != nil {
				log.G(ctx).WithError(err).Warn("wpar: stopwpar failed")
			}
		}
		if err := unmountBelow(baseDir); err != nil {
			return err
		}
		if err := runCmdDetached(ctx, "rmwpar", "-F", name); err != nil {
			return err
		}
		if _, err := lswparState(name); err == nil {
			return fmt.Errorf("WPAR %s still exists after rmwpar", name)
		}
	}
	if wpoolDir != "" {
		if err := ensureWpool(ctx); err != nil {
			return err
		}
		if err := removeTree(wpoolDir); err != nil {
			return err
		}
	}
	if err := removeTree(baseDir); err != nil {
		return err
	}
	// Last, because it needs space in the root file system.
	return setFilesystems(name, "")
}

// endPartitionCommands ends what a shim that died has left running for the WPAR
// or the directory in /wpool called name. An mkwpar that goes on would create
// the WPAR after its removal.
func endPartitionCommands(name string) error {
	// Less than the time that containerd gives the cleanup for a dead shim.
	deadline := time.Now().Add(100 * time.Second)
	signalled := map[int]bool{}
	global, err := statID("/")
	if err != nil {
		return err
	}
	for {
		out, err := exec.Command("/usr/bin/ps", "-A", "-o", "pid=", "-o", "ppid=", "-o", "args=").Output()
		if err != nil {
			return fmt.Errorf("ps: %w", err)
		}
		cmds := slices.DeleteFunc(partitionCommands(string(out), name), func(c partitionCommand) bool {
			// A container can give its processes any name.
			root, err := statID(filepath.Join("/proc", strconv.Itoa(c.pid), "root"))
			return err != nil || root != global
		})
		if len(cmds) == 0 {
			return nil
		}
		for _, c := range cmds {
			// mkwpar undoes its work on SIGTERM, but only once the command
			// that it runs at the time has ended, which can take minutes.
			// The others are left to finish: ended halfway, they leave the
			// WPAR in transition.
			switch c.name {
			case "mkwpar", "populate", "pax":
				// Once only: what mkwpar runs after that is its cleanup.
				if !signalled[c.pid] {
					for _, pid := range c.tree {
						signalled[pid] = true
						_ = unix.Kill(pid, unix.SIGTERM)
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s (pid %d) still works on %s", cmds[0].name, cmds[0].pid, name)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// wparLockFile has one byte to lock for each WPAR, at a hash of its name. The
// file stays open: closing any descriptor of it would release all locks that
// the process holds.
var wparLockFile = sync.OnceValues(func() (*os.File, error) {
	const path = "/var/run/containerd/wpar.lock"
	if err := os.MkdirAll(filepath.Dir(path), 0o711); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
})

// lockWPAR keeps other processes from removing the WPAR until unlock is
// called. Within the process, cmdMu does that.
func lockWPAR(name string) (unlock func(), err error) {
	f, err := wparLockFile()
	if err != nil {
		return nil, fmt.Errorf("open the lock file for WPARs: %w", err)
	}
	h := fnv.New32a()
	h.Write([]byte(name))
	lk := unix.Flock_t{Type: unix.F_WRLCK, Start: int64(h.Sum32()), Len: 1}
	if err := unix.FcntlFlock(f.Fd(), unix.F_SETLKW, &lk); err != nil {
		return nil, fmt.Errorf("lock WPAR %s: %w", name, err)
	}
	return func() {
		lk.Type = unix.F_UNLCK
		if err := unix.FcntlFlock(f.Fd(), unix.F_SETLK, &lk); err != nil {
			log.L.WithError(err).Errorf("wpar: unlock WPAR %s", name)
		}
	}, nil
}

// unmountBelow unmounts everything at and below dir, which stopwpar leaves
// mounted if a process of the host still uses it.
func unmountBelow(dir string) error {
	mounted, err := mountPoints()
	if err != nil {
		return err
	}
	var points []string
	for mp := range mounted {
		if mp == dir || strings.HasPrefix(mp, dir+"/") {
			points = append(points, mp)
		}
	}
	slices.Sort(points)
	slices.Reverse(points)
	for _, mp := range points {
		if err := unmount(mp); err != nil {
			return err
		}
	}
	return nil
}

// cleanupDeadWPAR removes the WPAR of a shim that died. found is false if the
// bundle has none.
func cleanupDeadWPAR(ctx context.Context, bundlePath string) (sf wparStateFile, found bool, err error) {
	data, err := os.ReadFile(statePath(bundlePath))
	if errors.Is(err, os.ErrNotExist) {
		return sf, false, nil
	}
	if err != nil {
		return sf, true, err
	}
	if err := json.Unmarshal(data, &sf); err != nil {
		return sf, true, fmt.Errorf("parse %s: %w", statePath(bundlePath), err)
	}
	if err := removeWPAR(ctx, sf.Name, sf.Wpool); err != nil {
		return sf, true, err
	}
	if err := os.Remove(statePath(bundlePath)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return sf, true, err
	}
	return sf, true, nil
}

// pathHasMounts reports whether any mount point in the system mount table is
// rooted under path (i.e. path is a prefix of the mount point).
func pathHasMounts(path string) (bool, error) {
	entries, err := mountinfo.GetMounts(nil)
	if err != nil {
		return false, err
	}
	prefix := strings.TrimRight(path, "/") + "/"
	for _, e := range entries {
		mp := strings.TrimRight(e.Mountpoint, "/") + "/"
		if strings.HasPrefix(mp, prefix) || e.Mountpoint == path {
			return true, nil
		}
	}
	return false, nil
}

// Wait returns a channel that is closed when the WPAR transitions to StateDown.
func (w *WPAR) Wait() <-chan struct{} {
	ch := make(chan struct{})
	w.mu.Lock()
	// Block until exitedAt is set, not just StateDown.
	// A newly created task is StateDown but has no exit yet; closing the channel
	// immediately would cause ctr/CRI to see an instant "exited 0" before the
	// container has run. waitForProcess sets exitedAt before closing waiters.
	if !w.exitedAt.IsZero() {
		close(ch)
	} else {
		w.waiters = append(w.waiters, ch)
	}
	w.mu.Unlock()
	return ch
}

// ---- helpers ----------------------------------------------------------------

// localNames keeps an AIX command from asking a name server. mkwpar looks up the
// hostname of the WPAR, which no name server knows, and lslpp runs rpm, which
// looks up the one of the node. If the name server does not answer, each lookup
// takes over a minute, and a pod sandbox more than the two minutes that the
// kubelet waits for it.
// The WPARs have no network, so there is nothing to find. Programs in the
// container do not get the variable: they start with an environment of their own.
func localNames(cmd *exec.Cmd) *exec.Cmd {
	cmd.Env = append(cmd.Environ(), "NSORDER=local")
	return cmd
}

// runCmdAt executes an external WPAR management command from the given working
// directory (always "/" for safety), logging stdout/stderr.
func runCmdAt(ctx context.Context, dir, name string, args ...string) error {
	cmd := localNames(exec.CommandContext(ctx, name, args...))
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	log.G(ctx).WithField("cmd", append([]string{name}, args...)).Debug("running wpar command")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %v: %w\n%s", name, args, err, out.String())
	}
	return nil
}

// lswparState queries lswpar for the named WPAR's state.
//
// The correct invocation is:
//
//	lswpar -c -q -a name,state NAME
//
// which outputs a single "name:state" line, e.g. "mywpar:A".
// "lswpar -n NAME" is NOT a valid flag combination.
func lswparState(name string) (State, error) {
	out, err := localNames(exec.Command("lswpar", "-c", "-q", "-a", "name,state", name)).Output()
	if err != nil {
		return StateUnknown, fmt.Errorf("lswpar -c -q -a name,state %s: %w", name, err)
	}
	// Expected output: "name:state\n"
	line := strings.TrimSpace(string(out))
	if line == "" {
		return StateUnknown, fmt.Errorf("wpar %q not found (empty lswpar output)", name)
	}
	// There may be multiple lines; use the first non-empty one.
	for _, l := range strings.Split(line, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		parts := strings.SplitN(l, ":", 2)
		if len(parts) < 2 {
			continue
		}
		state := strings.TrimSpace(parts[1])
		switch state {
		case "A":
			return StateActive, nil
		default:
			return StateDown, nil
		}
	}
	return StateUnknown, fmt.Errorf("wpar %q not found in lswpar output", name)
}

// BundlePath returns the task's OCI bundle directory.
func (w *WPAR) BundlePath() string { return w.bundlePath }

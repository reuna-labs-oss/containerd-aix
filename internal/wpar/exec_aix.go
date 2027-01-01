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

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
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

// stdio holds the paths of containerd's FIFOs for a process; an empty path
// stands for /dev/null.
type stdio struct {
	stdin, stdout, stderr string
	input                 *stdinSource // reads stdin; nil if that is empty
}

func newStdio(stdin, stdout, stderr string) stdio {
	s := stdio{stdin: stdin, stdout: stdout, stderr: stderr}
	if stdin != "" {
		s.input = &stdinSource{path: stdin, end: make(chan struct{})}
	}
	return s
}

// stdinSource reads containerd's stdin FIFO. Its writer may be late, or gone
// before the process starts: a client whose own input is empty opens and closes
// the FIFO at once, and then says so with CloseIO.
type stdinSource struct {
	path    string
	end     chan struct{} // closed when no writer will come any more
	endOnce sync.Once
}

// close says that there will be no more writers. What they wrote is still read.
func (s *stdinSource) close() {
	if s != nil {
		s.endOnce.Do(func() { close(s.end) })
	}
}

// open opens the FIFO. It blocks until there is a writer or close was called.
func (s *stdinSource) open() (*os.File, error) {
	opened := make(chan struct{})
	defer close(opened)
	go func() {
		select {
		case <-opened:
			return
		case <-s.end:
		}
		// Only a writer ends the blocking open below, so be one for a moment.
		for {
			f, err := os.OpenFile(s.path, os.O_WRONLY|unix.O_NONBLOCK, 0)
			if err == nil {
				f.Close()
			} else if !errors.Is(err, unix.ENXIO) { // ENXIO: no reader yet
				return
			}
			select {
			case <-opened:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
	return os.OpenFile(s.path, os.O_RDONLY, 0)
}

// copyTo copies the input to out and then closes that, which the process reads
// as the end of its input.
func (s *stdinSource) copyTo(out *os.File) {
	defer out.Close()
	in, err := s.open()
	if err != nil {
		log.L.WithError(err).Error("wpar: open stdin fifo")
		return
	}
	defer in.Close()
	_, _ = io.Copy(out, in)
}

// stdioFiles are the files that attach opened.
type stdioFiles struct {
	child  []*os.File // for the process; closed here once it has its own
	keeper []*os.File // held until the process ends
	onExit []func()
}

func (f *stdioFiles) afterStart() { closeAll(&f.child) }
func (f *stdioFiles) afterExit() {
	closeAll(&f.child)
	closeAll(&f.keeper)
	for _, fn := range f.onExit {
		fn()
	}
	f.onExit = nil
}

func closeAll(files *[]*os.File) {
	for _, f := range *files {
		f.Close()
	}
	*files = nil
}

// readerTimeout is how long attach waits for containerd to open a FIFO.
var readerTimeout = 10 * time.Second

// waitForReader returns a writer of the FIFO once somebody has opened it, or is
// opening it, for reading. It returns nil if nobody does for readerTimeout.
func waitForReader(path string) (*os.File, error) {
	deadline := time.Now().Add(readerTimeout)
	for {
		f, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, unix.ENXIO) { // ENXIO: no reader
			return nil, err
		}
		if time.Now().After(deadline) {
			log.L.WithField("path", path).Warn("wpar: nobody reads the output")
			return nil, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// attach connects cmd to the FIFOs. It waits for the readers of stdout and
// stderr, which containerd opens in the background; stdin is opened in the
// background here.
func (s stdio) attach(cmd *exec.Cmd) (_ *stdioFiles, retErr error) {
	files := &stdioFiles{}
	defer func() {
		if retErr != nil {
			files.afterExit()
		}
	}()
	if s.input != nil {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, fmt.Errorf("create the stdin pipe: %w", err)
		}
		files.child = append(files.child, r)
		files.onExit = append(files.onExit, s.input.close)
		cmd.Stdin = r
		go s.input.copyTo(w)
	}
	open := func(path string) (*os.File, error) {
		// Without a reader, what a process writes that ends at once is lost,
		// and containerd then waits for a writer for ever. So first wait for
		// containerd, and stay a writer until the process is one.
		first, err := waitForReader(path)
		if err != nil {
			return nil, err
		}
		if first != nil {
			defer first.Close()
		}
		// The process must not get SIGPIPE while containerd restarts and
		// nobody reads, so keep a reader of our own, which reads nothing.
		k, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		files.keeper = append(files.keeper, k)
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return nil, err
		}
		files.child = append(files.child, f)
		return f, nil
	}
	if s.stdout != "" {
		f, err := open(s.stdout)
		if err != nil {
			return nil, fmt.Errorf("open stdout fifo: %w", err)
		}
		cmd.Stdout = f
	}
	if s.stderr != "" {
		f, err := open(s.stderr)
		if err != nil {
			return nil, fmt.Errorf("open stderr fifo: %w", err)
		}
		cmd.Stderr = f
	}
	return files, nil
}

// exitStatus converts the result of exec.Cmd.Wait to an exit status, 128+n for
// a process that signal n ended.
func exitStatus(waitErr error) uint32 {
	if waitErr == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		// The exit status is unknown. Never report that as success.
		return exitUnknown
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return uint32(128 + ws.Signal())
	}
	return uint32(exitErr.ExitCode())
}

func publishExit(ctx context.Context, publisher shim.Publisher, containerID, id string, pid, status uint32, at time.Time) {
	if publisher == nil {
		return
	}
	if err := publisher.Publish(ctx, runtime.TaskExitEventTopic, &eventstypes.TaskExit{
		ContainerID: containerID,
		ID:          id,
		Pid:         pid,
		ExitStatus:  status,
		ExitedAt:    timestamppb.New(at),
	}); err != nil {
		log.G(ctx).WithError(err).WithField("id", id).Error("wpar: cannot publish the exit event")
	}
}

// execProcess is an additional process in a running container.
type execProcess struct {
	containerID string
	execID      string
	stdio       stdio
	command     func() (*exec.Cmd, *stdioFiles, error)
	signal      func(ctx context.Context, pid int, sig unix.Signal) error
	// fixStatus corrects the exit status for the last signal sent. Optional.
	fixStatus func(status, signal uint32) uint32

	mu         sync.Mutex
	started    bool
	pid        uint32
	exitStatus uint32
	exitedAt   time.Time
	lastSignal uint32
	done       chan struct{} // closed when the process ended
}

func (p *execProcess) start(publisher shim.Publisher, pubCtx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return fmt.Errorf("exec %q was started before: %w", p.execID, errdefs.ErrFailedPrecondition)
	}
	cmd, files, err := p.command()
	if err != nil {
		return err
	}
	err = cmd.Start()
	files.afterStart()
	if err != nil {
		files.afterExit()
		return fmt.Errorf("start %s: %w", cmd.Path, err)
	}
	p.started = true
	p.pid = uint32(cmd.Process.Pid)
	go func() {
		err := cmd.Wait()
		files.afterExit()
		p.mu.Lock()
		p.exitStatus = exitStatus(err)
		if p.fixStatus != nil {
			p.exitStatus = p.fixStatus(p.exitStatus, p.lastSignal)
		}
		p.exitedAt = time.Now()
		pid, status, at := p.pid, p.exitStatus, p.exitedAt
		p.mu.Unlock()
		publishExit(pubCtx, publisher, p.containerID, p.execID, pid, status, at)
		close(p.done)
	}()
	return nil
}

func (p *execProcess) kill(ctx context.Context, sig uint32) error {
	p.mu.Lock()
	pid, running := int(p.pid), p.started && p.exitedAt.IsZero()
	if running {
		p.lastSignal = sig
	}
	p.mu.Unlock()
	if !running {
		return fmt.Errorf("exec %q is not running: %w", p.execID, errdefs.ErrNotFound)
	}
	err := p.signal(ctx, pid, unix.Signal(sig))
	if errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("exec %q is not running: %w", p.execID, errdefs.ErrNotFound)
	}
	return err
}

// status returns the PID, and the exit status and time if it ended.
func (p *execProcess) status() (pid, status uint32, exitedAt time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pid, p.exitStatus, p.exitedAt
}

// execSet holds the additional processes of a container.
type execSet struct {
	mu    sync.Mutex
	procs map[string]*execProcess
}

func (s *execSet) add(p *execProcess) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.procs[p.execID]; ok {
		return fmt.Errorf("exec %q: %w", p.execID, errdefs.ErrAlreadyExists)
	}
	if s.procs == nil {
		s.procs = make(map[string]*execProcess)
	}
	p.done = make(chan struct{})
	s.procs[p.execID] = p
	return nil
}

func (s *execSet) get(id string) (*execProcess, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.procs[id]
	if !ok {
		return nil, fmt.Errorf("exec %q: %w", id, errdefs.ErrNotFound)
	}
	return p, nil
}

func (s *execSet) remove(id string) error {
	p, err := s.get(id)
	if err != nil {
		return err
	}
	p.mu.Lock()
	running := p.started && p.exitedAt.IsZero()
	p.mu.Unlock()
	if running {
		return fmt.Errorf("exec %q is still running: %w", id, errdefs.ErrFailedPrecondition)
	}
	s.mu.Lock()
	delete(s.procs, id)
	s.mu.Unlock()
	return nil
}

// waitAll waits for the processes to end, so that their exit events come before
// the one of the container.
func (s *execSet) waitAll(timeout time.Duration) {
	s.mu.Lock()
	var running []*execProcess
	for _, p := range s.procs {
		p.mu.Lock()
		if p.started {
			running = append(running, p)
		}
		p.mu.Unlock()
	}
	s.mu.Unlock()
	deadline := time.After(timeout)
	for _, p := range running {
		select {
		case <-p.done:
		case <-deadline:
			return
		}
	}
}

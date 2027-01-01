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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	cgroupstats "github.com/containerd/cgroups/v3/cgroup1/stats"
	shimapi "github.com/containerd/containerd/api/runtime/task/v3"
	tasktypes "github.com/containerd/containerd/api/types/task"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"
	"github.com/containerd/log"
	"github.com/containerd/ttrpc"
	"github.com/containerd/typeurl/v2"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/pkg/shim"
	"github.com/containerd/containerd/v2/pkg/shutdown"
)

// Verify interface at compile time.
var _ shimapi.TTRPCTaskService = (*Service)(nil)

// task is what the service needs from a container, whichever mode runs it:
// *WPAR (system WPAR mode) or *hostTask (host mode).
type task interface {
	Pid() uint32
	CurrentState() State
	ExitStatus() (uint32, time.Time)
	Start(ctx context.Context, publisher shim.Publisher, pubCtx context.Context) error
	Kill(ctx context.Context, signal uint32, all bool) error
	Delete(ctx context.Context) error
	// Exec prepares another process, which Execs then holds.
	Exec(execID string, proc *specs.Process, io stdio) error
	Execs() *execSet
	// CloseStdin says that nobody will write to the stdin FIFO any more.
	CloseStdin()
	Pids() ([]int, error)
	Usage() (containerUsage, error)
	Wait() <-chan struct{}
	releaseWaiters()
	BundlePath() string
}

var (
	_ task = (*WPAR)(nil)
	_ task = (*hostTask)(nil)
)

// Service implements the containerd task v3 ttrpc API backed by AIX WPARs
// or, for runtime handlers configured with mode = "host", by host processes.
type Service struct {
	mu sync.Mutex
	// tasks maps task ID → task.
	tasks map[string]task
	// teardowns maps the ID of a deleted task to a channel that is closed when
	// its WPAR has been removed, which outlives the Delete call.
	teardowns map[string]<-chan struct{}
	// creating counts the running Create calls, whose tasks are not in tasks
	// yet. wantExit records a Shutdown call that came during one.
	creating int
	wantExit bool

	publisher shim.Publisher
	sd        shutdown.Service
	// context is the long-lived background context used for event publishing.
	context context.Context
}

// NewService creates a new WPAR task service.
func NewService(ctx context.Context, publisher shim.Publisher, sd shutdown.Service) (*Service, error) {
	s := &Service{
		tasks:     make(map[string]task),
		teardowns: make(map[string]<-chan struct{}),
		publisher: publisher,
		sd:        sd,
		context:   ctx,
	}
	return s, nil
}

// RegisterTTRPC registers the service on the given ttrpc server.
func (s *Service) RegisterTTRPC(server *ttrpc.Server) error {
	shimapi.RegisterTTRPCTaskService(server, s)
	return nil
}

// ---- TTRPCTaskService implementation ----------------------------------------

// Create a new WPAR-backed task.
//
// The OCI bundle (r.Bundle) must have been prepared by the snapshotter /
// bundle manager before this call. We use the bundle's "rootfs" directory as
// the WPAR root directory.
func (s *Service) Create(ctx context.Context, r *shimapi.CreateTaskRequest) (_ *shimapi.CreateTaskResponse, err error) {
	log.G(ctx).WithField("id", r.ID).WithField("bundle", r.Bundle).Debug("wpar: Create")

	s.mu.Lock()
	s.creating++
	s.wantExit = false
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.creating--
		exit := s.wantExit && s.idle()
		s.mu.Unlock()
		if exit {
			s.exitWhenIdle()
		}
	}()

	// The mode comes from the runtime handler's configuration, never from
	// the container's spec or annotations.
	cfg, err := LoadRuntimeConfig(r.Options)
	if err != nil {
		return nil, errgrpc.ToGRPC(fmt.Errorf("%w: %w", errdefs.ErrInvalidArgument, err))
	}

	// Validate the spec before touching the filesystem.
	if r.Terminal {
		return nil, errgrpc.ToGRPC(asInvalid(refuse("terminal")))
	}
	if r.Checkpoint != "" {
		return nil, errgrpc.ToGRPC(asInvalid(refuse("restoring a checkpoint")))
	}
	spec, err := readSpec(r.Bundle)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	var (
		hostPlan *HostPlan
		wparPlan *WPARPlan
	)
	if cfg.Mode == ModeHost {
		hostname, err := os.Hostname()
		if err != nil {
			return nil, errgrpc.ToGRPC(fmt.Errorf("hostname: %w", err))
		}
		hostPlan, err = PlanHost(spec, cfg, hostname)
		if err != nil {
			return nil, errgrpc.ToGRPC(asInvalid(err))
		}
	} else if wparPlan, err = PlanWPAR(spec, cfg); err != nil {
		return nil, errgrpc.ToGRPC(asInvalid(err))
	}

	// A task that reuses the ID gets the same WPAR name: let the removal of the
	// old WPAR finish first.
	if err := s.waitTeardown(ctx, r.ID); err != nil {
		return nil, errgrpc.ToGRPC(err)
	}

	rootdir := bundleRootfs(r.Bundle)
	if err := os.MkdirAll(rootdir, 0711); err != nil {
		return nil, errgrpc.ToGRPC(fmt.Errorf("create rootfs dir %s: %w", rootdir, err))
	}

	// Mount the image rootfs layers into bundle/rootfs as containerd expects.
	// r.Rootfs carries the snapshotter mounts; we must apply them before the
	// WPAR is created so the pax copy in Create sees the image content.
	if len(r.Rootfs) > 0 {
		var mounts []mount.Mount
		for _, m := range r.Rootfs {
			mounts = append(mounts, mount.Mount{
				Type:    m.Type,
				Source:  m.Source,
				Target:  m.Target,
				Options: m.Options,
			})
		}
		if err := mount.All(mounts, rootdir); err != nil {
			return nil, errgrpc.ToGRPC(fmt.Errorf("mount rootfs: %w", err))
		}
	}

	io := newStdio(r.Stdin, r.Stdout, r.Stderr)
	var t task
	if cfg.Mode == ModeHost {
		h := newHostTask(r.ID, r.Bundle, rootdir, cfg, hostPlan)
		h.stdio = io
		err, t = h.Create(ctx), h
	} else {
		w := NewWPAR(r.ID, r.Bundle, rootdir, wparPlan)
		w.stdio = io
		err, t = w.Create(ctx), w
	}
	if err != nil {
		_ = mount.UnmountRecursive(rootdir, 0)
		return nil, errgrpc.ToGRPC(asInvalid(err))
	}

	s.mu.Lock()
	s.tasks[r.ID] = t
	s.mu.Unlock()

	return &shimapi.CreateTaskResponse{Pid: t.Pid()}, nil
}

// asInvalid marks the refusal of a spec as the caller's error.
func asInvalid(err error) error {
	if errors.Is(err, ErrUnsupported) || errors.Is(err, ErrPrivilegeNotGranted) {
		// Not two %w: errgrpc would send the text of every error in the tree.
		return fmt.Errorf("%w: %s", errdefs.ErrInvalidArgument, err)
	}
	return err
}

// Start runs the container process, or an additional one prepared by Exec.
func (s *Service) Start(ctx context.Context, r *shimapi.StartRequest) (*shimapi.StartResponse, error) {
	log.G(ctx).WithField("id", r.ID).WithField("exec_id", r.ExecID).Debug("wpar: Start")

	t, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	if r.ExecID != "" {
		p, err := t.Execs().get(r.ExecID)
		if err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		if t.CurrentState() != StateActive {
			return nil, errgrpc.ToGRPC(fmt.Errorf("container %q is not running: %w", r.ID, errdefs.ErrFailedPrecondition))
		}
		if err := p.start(s.publisher, s.context); err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		pid, _, _ := p.status()
		return &shimapi.StartResponse{Pid: pid}, nil
	}
	if err := t.Start(ctx, s.publisher, s.context); err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	return &shimapi.StartResponse{Pid: t.Pid()}, nil
}

// readSpec reads the bundle's whole OCI spec.
func readSpec(bundlePath string) (*specs.Spec, error) {
	data, err := os.ReadFile(bundlePath + "/config.json")
	if err != nil {
		return nil, fmt.Errorf("read config.json: %w", err)
	}
	var spec specs.Spec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("parse config.json: %w", err)
	}
	return &spec, nil
}

// Delete stops and destroys a WPAR and unmounts the bundle rootfs.
func (s *Service) Delete(ctx context.Context, r *shimapi.DeleteRequest) (*shimapi.DeleteResponse, error) {
	log.G(ctx).WithField("id", r.ID).WithField("exec_id", r.ExecID).Debug("wpar: Delete")

	w, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	if r.ExecID != "" {
		p, err := w.Execs().get(r.ExecID)
		if err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		if err := w.Execs().remove(r.ExecID); err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		pid, status, exitedAt := p.status()
		return &shimapi.DeleteResponse{Pid: pid, ExitStatus: status, ExitedAt: timestamp(exitedAt)}, nil
	}

	exitCode, exitedAt := w.ExitStatus()

	if err := w.Delete(ctx); err != nil {
		return nil, errgrpc.ToGRPC(err)
	}

	// Unmount the bundle rootfs now that the WPAR has been removed.
	rootdir := bundleRootfs(w.BundlePath())
	if err := mount.UnmountRecursive(rootdir, 0); err != nil {
		log.G(ctx).WithError(err).Warn("wpar: failed to unmount rootfs on delete")
	}

	s.mu.Lock()
	delete(s.tasks, r.ID)
	if wp, ok := w.(*WPAR); ok {
		s.teardowns[r.ID] = wp.teardownDone
	}
	// Release any goroutines blocked in Wait so they don't leak.
	w.releaseWaiters()
	s.mu.Unlock()

	return &shimapi.DeleteResponse{Pid: w.Pid(), ExitStatus: exitCode, ExitedAt: timestamp(exitedAt)}, nil
}

// State returns the current status of the WPAR.
func (s *Service) State(ctx context.Context, r *shimapi.StateRequest) (*shimapi.StateResponse, error) {
	w, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}

	if r.ExecID != "" {
		p, err := w.Execs().get(r.ExecID)
		if err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		pid, status, exitedAt := p.status()
		resp := &shimapi.StateResponse{
			ID: r.ID, ExecID: r.ExecID, Bundle: w.BundlePath(), Pid: pid,
			Stdin: p.stdio.stdin, Stdout: p.stdio.stdout, Stderr: p.stdio.stderr,
			Status: tasktypes.Status_CREATED, ExitStatus: status, ExitedAt: timestamp(exitedAt),
		}
		if !exitedAt.IsZero() {
			resp.Status = tasktypes.Status_STOPPED
		} else if pid != 0 {
			resp.Status = tasktypes.Status_RUNNING
		}
		return resp, nil
	}

	exitCode, exitedAt := w.ExitStatus()

	resp := &shimapi.StateResponse{
		ID:         r.ID,
		Bundle:     w.BundlePath(),
		Pid:        w.Pid(),
		ExitStatus: exitCode,
	}
	switch w.CurrentState() {
	case StateActive:
		resp.Status = tasktypes.Status_RUNNING
	case StateDown:
		if !exitedAt.IsZero() {
			resp.Status = tasktypes.Status_STOPPED
			resp.ExitedAt = timestamppb.New(exitedAt)
		} else {
			resp.Status = tasktypes.Status_CREATED
		}
	default:
		resp.Status = tasktypes.Status_CREATED
	}
	return resp, nil
}

// Kill signals the WPAR.
func (s *Service) Kill(ctx context.Context, r *shimapi.KillRequest) (*emptypb.Empty, error) {
	log.G(ctx).WithField("id", r.ID).WithField("signal", r.Signal).Debug("wpar: Kill")

	w, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	if r.ExecID != "" {
		p, err := w.Execs().get(r.ExecID)
		if err == nil {
			err = p.kill(ctx, r.Signal)
		}
		if err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		return &emptypb.Empty{}, nil
	}
	if err := w.Kill(ctx, r.Signal, r.All); err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	return &emptypb.Empty{}, nil
}

// Wait blocks until the WPAR exits and returns its status.
func (s *Service) Wait(ctx context.Context, r *shimapi.WaitRequest) (*shimapi.WaitResponse, error) {
	log.G(ctx).WithField("id", r.ID).Debug("wpar: Wait")

	w, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}

	var (
		done   <-chan struct{}
		status = w.ExitStatus
	)
	if r.ExecID != "" {
		p, err := w.Execs().get(r.ExecID)
		if err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		done, status = p.done, func() (uint32, time.Time) {
			_, status, exitedAt := p.status()
			return status, exitedAt
		}
	} else {
		done = w.Wait()
	}
	select {
	case <-ctx.Done():
		return nil, errgrpc.ToGRPC(ctx.Err())
	case <-done:
	}

	exitCode, exitedAt := status()
	return &shimapi.WaitResponse{ExitStatus: exitCode, ExitedAt: timestamp(exitedAt)}, nil
}

// Connect returns the shim and task PIDs.
func (s *Service) Connect(ctx context.Context, r *shimapi.ConnectRequest) (*shimapi.ConnectResponse, error) {
	pid := uint32(os.Getpid())
	var taskPid uint32
	if w, err := s.get(r.ID); err == nil {
		taskPid = w.Pid()
	}
	return &shimapi.ConnectResponse{
		ShimPid: pid,
		TaskPid: taskPid,
	}, nil
}

// Shutdown stops the shim process.  It is a no-op while any tasks remain
// (matches the runc shim behaviour — the shim must not exit while a pod's
// sandbox and containers share the same process).
//
// containerd calls it right after Delete, when the WPAR is still being removed.
// Exiting then would abandon the removal halfway and leak its directories, so
// the call returns at once but the process exits only when all is removed.
func (s *Service) Shutdown(ctx context.Context, r *shimapi.ShutdownRequest) (*emptypb.Empty, error) {
	log.G(ctx).Debug("wpar: Shutdown")
	s.mu.Lock()
	idle := s.idle()
	// The container of a pod may be in creation when its sandbox ends.
	s.wantExit = s.creating > 0
	s.mu.Unlock()
	if idle {
		s.exitWhenIdle()
	}
	return &emptypb.Empty{}, nil
}

// idle reports whether there is no task, nor one in creation. The caller holds
// s.mu.
func (s *Service) idle() bool { return len(s.tasks)+s.creating == 0 }

// exitWhenIdle ends the shim once all removals have finished, unless there is
// another task by then, which will bring its own Shutdown.
func (s *Service) exitWhenIdle() {
	s.mu.Lock()
	var pending []<-chan struct{}
	for _, done := range s.teardowns {
		pending = append(pending, done)
	}
	s.mu.Unlock()
	go func() {
		for _, done := range pending {
			<-done
		}
		s.mu.Lock()
		idle := s.idle()
		s.mu.Unlock()
		if idle {
			s.sd.Shutdown()
		}
	}()
}

// waitTeardown waits until the WPAR of a deleted task with this ID is removed.
func (s *Service) waitTeardown(ctx context.Context, id string) error {
	s.mu.Lock()
	done, ok := s.teardowns[id]
	s.mu.Unlock()
	if !ok {
		return nil
	}
	select {
	case <-done:
	case <-ctx.Done():
		return fmt.Errorf("previous WPAR of task %q is still being removed: %w", id, ctx.Err())
	}
	s.mu.Lock()
	delete(s.teardowns, id)
	s.mu.Unlock()
	return nil
}

// Pids returns all processes of the container.
func (s *Service) Pids(ctx context.Context, r *shimapi.PidsRequest) (*shimapi.PidsResponse, error) {
	t, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	pids, err := t.Pids()
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	resp := &shimapi.PidsResponse{}
	for _, pid := range pids {
		resp.Processes = append(resp.Processes, &tasktypes.ProcessInfo{Pid: uint32(pid)})
	}
	return resp, nil
}

// Stats returns the CPU time, resident memory and number of processes of the
// container, in the cgroup v1 format, which containerd's clients understand.
// There is nothing to fill in the other fields with.
func (s *Service) Stats(ctx context.Context, r *shimapi.StatsRequest) (*shimapi.StatsResponse, error) {
	t, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	if t.CurrentState() != StateActive {
		return nil, errgrpc.ToGRPC(fmt.Errorf("container %q is not running: %w", r.ID, errdefs.ErrFailedPrecondition))
	}
	u, err := t.Usage()
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	data, err := typeurl.MarshalAnyToProto(&cgroupstats.Metrics{
		Pids: &cgroupstats.PidsStat{Current: uint64(u.pids)},
		CPU:  &cgroupstats.CPUStat{Usage: &cgroupstats.CPUUsage{Total: uint64(u.cpu)}},
		Memory: &cgroupstats.MemoryStat{
			RSS:   u.rssBytes,
			Usage: &cgroupstats.MemoryEntry{Usage: u.rssBytes},
		},
	})
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	return &shimapi.StatsResponse{Stats: data}, nil
}

// Exec prepares an additional process in a running container. Start runs it.
func (s *Service) Exec(ctx context.Context, r *shimapi.ExecProcessRequest) (*emptypb.Empty, error) {
	log.G(ctx).WithField("id", r.ID).WithField("exec_id", r.ExecID).Debug("wpar: Exec")

	t, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	if r.Terminal {
		return nil, errgrpc.ToGRPC(asInvalid(refuse("terminal")))
	}
	if t.CurrentState() != StateActive {
		return nil, errgrpc.ToGRPC(fmt.Errorf("container %q is not running: %w", r.ID, errdefs.ErrFailedPrecondition))
	}
	var proc specs.Process
	if err := json.Unmarshal(r.Spec.GetValue(), &proc); err != nil {
		return nil, errgrpc.ToGRPC(fmt.Errorf("%w: parse the process: %w", errdefs.ErrInvalidArgument, err))
	}
	if err := t.Exec(r.ExecID, &proc, newStdio(r.Stdin, r.Stdout, r.Stderr)); err != nil {
		return nil, errgrpc.ToGRPC(asInvalid(err))
	}
	return &emptypb.Empty{}, nil
}

// Pause — WPARs do not support suspend; not implemented.
func (s *Service) Pause(ctx context.Context, r *shimapi.PauseRequest) (*emptypb.Empty, error) {
	return nil, errgrpc.ToGRPC(errdefs.ErrNotImplemented)
}

// Resume — WPARs do not support suspend; not implemented.
func (s *Service) Resume(ctx context.Context, r *shimapi.ResumeRequest) (*emptypb.Empty, error) {
	return nil, errgrpc.ToGRPC(errdefs.ErrNotImplemented)
}

// Checkpoint — live migration / checkpoint is not yet implemented.
func (s *Service) Checkpoint(ctx context.Context, r *shimapi.CheckpointTaskRequest) (*emptypb.Empty, error) {
	return nil, errgrpc.ToGRPC(errdefs.ErrNotImplemented)
}

// ResizePty — there are no terminals; Create and Exec refuse them.
func (s *Service) ResizePty(ctx context.Context, r *shimapi.ResizePtyRequest) (*emptypb.Empty, error) {
	return nil, errgrpc.ToGRPC(errdefs.ErrNotImplemented)
}

// CloseIO says that the client has closed its end of the stdin FIFO, which it
// may have done before the process was there to notice.
func (s *Service) CloseIO(ctx context.Context, r *shimapi.CloseIORequest) (*emptypb.Empty, error) {
	t, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	if !r.Stdin {
		return &emptypb.Empty{}, nil
	}
	if r.ExecID == "" {
		t.CloseStdin()
		return &emptypb.Empty{}, nil
	}
	p, err := t.Execs().get(r.ExecID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	p.stdio.input.close()
	return &emptypb.Empty{}, nil
}

// Update — dynamic resource updates for WPARs are not yet implemented.
func (s *Service) Update(ctx context.Context, r *shimapi.UpdateTaskRequest) (*emptypb.Empty, error) {
	return nil, errgrpc.ToGRPC(errdefs.ErrNotImplemented)
}

// ---- helpers ----------------------------------------------------------------

func (s *Service) get(id string) (task, error) {
	s.mu.Lock()
	w, ok := s.tasks[id]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("task %q: %w", id, errdefs.ErrNotFound)
	}
	return w, nil
}

// timestamp converts t; the zero time stands for "not yet".
func timestamp(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t)
}

// bundleRootfs returns the path to the OCI bundle's rootfs directory.
func bundleRootfs(bundlePath string) string {
	return bundlePath + "/rootfs"
}

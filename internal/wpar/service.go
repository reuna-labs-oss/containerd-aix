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

	shimapi "github.com/containerd/containerd/api/runtime/task/v3"
	tasktypes "github.com/containerd/containerd/api/types/task"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"
	"github.com/containerd/log"
	"github.com/containerd/ttrpc"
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
	Kill(ctx context.Context, signal uint32, all bool) error
	Delete(ctx context.Context) error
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

	// The mode comes from the runtime handler's configuration, never from
	// the container's spec or annotations.
	cfg, err := LoadRuntimeConfig(r.Options)
	if err != nil {
		return nil, errgrpc.ToGRPC(fmt.Errorf("%w: %w", errdefs.ErrInvalidArgument, err))
	}

	// Validate a host-mode spec before touching the filesystem.
	var plan *HostPlan
	if cfg.Mode == ModeHost {
		if r.Terminal {
			return nil, errgrpc.ToGRPC(fmt.Errorf("%w: terminal: %w", errdefs.ErrInvalidArgument, ErrHostUnsupported))
		}
		spec, err := readSpec(r.Bundle)
		if err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		hostname, err := os.Hostname()
		if err != nil {
			return nil, errgrpc.ToGRPC(fmt.Errorf("hostname: %w", err))
		}
		if plan, err = PlanHost(spec, cfg, hostname); err != nil {
			if errors.Is(err, ErrHostUnsupported) {
				err = fmt.Errorf("%w: %w", errdefs.ErrInvalidArgument, err)
			}
			return nil, errgrpc.ToGRPC(err)
		}
	} else {
		spec, err := readSpec(r.Bundle)
		if err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		if err := CheckPrivilegeRequest(spec, cfg); err != nil {
			return nil, errgrpc.ToGRPC(fmt.Errorf("%w: %w", errdefs.ErrInvalidArgument, err))
		}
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

	var t task
	switch cfg.Mode {
	case ModeHost:
		h := newHostTask(r.ID, r.Bundle, rootdir, cfg, plan)
		h.stdoutFIFO = r.Stdout
		h.stderrFIFO = r.Stderr
		if err := h.Create(ctx); err != nil {
			_ = mount.UnmountRecursive(rootdir, 0)
			return nil, errgrpc.ToGRPC(err)
		}
		t = h
	default:
		w := NewWPAR(r.ID, r.Bundle, rootdir)
		// Store the FIFO paths from the request; they are consumed in Start.
		// (StartRequest has no Stdout/Stderr fields — only CreateTaskRequest does.)
		w.stdoutFIFO = r.Stdout
		w.stderrFIFO = r.Stderr

		if err := w.Create(ctx); err != nil {
			// Best-effort unmount on failure.
			_ = mount.UnmountRecursive(rootdir, 0)
			return nil, errgrpc.ToGRPC(err)
		}
		t = w
	}

	s.mu.Lock()
	s.tasks[r.ID] = t
	s.mu.Unlock()

	return &shimapi.CreateTaskResponse{Pid: t.Pid()}, nil
}

// Start activates a previously created WPAR and runs the container process.
func (s *Service) Start(ctx context.Context, r *shimapi.StartRequest) (*shimapi.StartResponse, error) {
	log.G(ctx).WithField("id", r.ID).Debug("wpar: Start")

	t, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	if h, ok := t.(*hostTask); ok {
		if err := h.Start(ctx, s.publisher, s.context); err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		return &shimapi.StartResponse{Pid: h.Pid()}, nil
	}
	w := t.(*WPAR)

	// Extract the OCI spec (args, env, cwd) from config.json.
	specArgs, specEnv, specCwd, err := extractStartParams(w.bundlePath)
	if err != nil {
		return nil, errgrpc.ToGRPC(fmt.Errorf("extract spec params: %w", err))
	}

	// FIFO paths were stored at Create time from CreateTaskRequest.Stdout/Stderr.
	if err := w.Start(ctx, specArgs, specEnv, specCwd, w.stdoutFIFO, w.stderrFIFO, s.publisher, s.context); err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	return &shimapi.StartResponse{Pid: w.Pid()}, nil
}

// extractStartParams reads the OCI spec from the bundle and returns the
// process args, env, and cwd. FIFO paths are not read here — they come
// from the ttrpc request.
func extractStartParams(bundlePath string) (args []string, env []string, cwd string, err error) {
	specPath := bundlePath + "/config.json"
	data, readErr := os.ReadFile(specPath)
	if readErr != nil {
		return nil, nil, "", fmt.Errorf("read config.json: %w", readErr)
	}

	// Minimal struct to decode the parts of the OCI spec we need.
	var spec struct {
		Process struct {
			Args []string `json:"args"`
			Env  []string `json:"env"`
			Cwd  string   `json:"cwd"`
		} `json:"process"`
	}
	if jsonErr := json.Unmarshal(data, &spec); jsonErr != nil {
		return nil, nil, "", fmt.Errorf("parse config.json: %w", jsonErr)
	}

	return spec.Process.Args, spec.Process.Env, spec.Process.Cwd, nil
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
	log.G(ctx).WithField("id", r.ID).Debug("wpar: Delete")

	w, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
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

	resp := &shimapi.DeleteResponse{
		Pid:        w.Pid(),
		ExitStatus: exitCode,
	}
	if !exitedAt.IsZero() {
		resp.ExitedAt = timestamppb.New(exitedAt)
	}
	return resp, nil
}

// State returns the current status of the WPAR.
func (s *Service) State(ctx context.Context, r *shimapi.StateRequest) (*shimapi.StateResponse, error) {
	w, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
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

	select {
	case <-ctx.Done():
		return nil, errgrpc.ToGRPC(ctx.Err())
	case <-w.Wait():
	}

	exitCode, exitedAt := w.ExitStatus()
	resp := &shimapi.WaitResponse{ExitStatus: exitCode}
	if !exitedAt.IsZero() {
		resp.ExitedAt = timestamppb.New(exitedAt)
	}
	return resp, nil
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
	remaining := len(s.tasks)
	var pending []<-chan struct{}
	for _, done := range s.teardowns {
		pending = append(pending, done)
	}
	s.mu.Unlock()
	if remaining > 0 {
		return &emptypb.Empty{}, nil
	}
	go func() {
		for _, done := range pending {
			<-done
		}
		// A task created in the meantime will bring its own Shutdown.
		s.mu.Lock()
		remaining := len(s.tasks)
		s.mu.Unlock()
		if remaining == 0 {
			s.sd.Shutdown()
		}
	}()
	return &emptypb.Empty{}, nil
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

// Pids returns the list of PIDs inside the WPAR.
// For now we return only the known init PID.
func (s *Service) Pids(ctx context.Context, r *shimapi.PidsRequest) (*shimapi.PidsResponse, error) {
	w, err := s.get(r.ID)
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	pid := w.Pid()
	resp := &shimapi.PidsResponse{}
	if pid != 0 {
		resp.Processes = append(resp.Processes, &tasktypes.ProcessInfo{Pid: pid})
	}
	return resp, nil
}

// Stats returns resource statistics for the WPAR.
// Full implementation requires parsing lswpar -E output; returns not-implemented for now.
func (s *Service) Stats(ctx context.Context, r *shimapi.StatsRequest) (*shimapi.StatsResponse, error) {
	return nil, errgrpc.ToGRPC(errdefs.ErrNotImplemented)
}

// Exec is not yet fully implemented. Returns ErrNotImplemented with proper gRPC
// error conversion so CRI can handle it gracefully.
func (s *Service) Exec(ctx context.Context, r *shimapi.ExecProcessRequest) (*emptypb.Empty, error) {
	log.G(ctx).WithField("id", r.ID).WithField("exec_id", r.ExecID).Debug("wpar: Exec not implemented")
	return nil, errgrpc.ToGRPC(errdefs.ErrNotImplemented)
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

// ResizePty — TTY resize inside a WPAR is not yet implemented.
func (s *Service) ResizePty(ctx context.Context, r *shimapi.ResizePtyRequest) (*emptypb.Empty, error) {
	return nil, errgrpc.ToGRPC(errdefs.ErrNotImplemented)
}

// CloseIO — closing stdio FDs for exec processes is not yet implemented.
func (s *Service) CloseIO(ctx context.Context, r *shimapi.CloseIORequest) (*emptypb.Empty, error) {
	return nil, errgrpc.ToGRPC(errdefs.ErrNotImplemented)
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

// bundleRootfs returns the path to the OCI bundle's rootfs directory.
func bundleRootfs(bundlePath string) string {
	return bundlePath + "/rootfs"
}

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
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	cgroupstats "github.com/containerd/cgroups/v3/cgroup1/stats"
	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"
)

// A container's processes are recognised by their root directory: every host
// container is chrooted into a mount of its own, and a system WPAR has its own
// base directory. Unlike the process group or the parent PID, a process cannot
// leave that behind with setsid(2) or by outliving its parent.
//
// lstat(2) of /proc/PID/root reports the device and inode of the root
// directory of the process. Following the link does not work: it reads "/".

// fileID identifies a directory.
type fileID struct {
	dev uint64
	ino uint64
}

func statID(path string) (fileID, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return fileID{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, fmt.Errorf("no device and inode for %s", path)
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}

// pidsWithRoot returns the processes whose root directory is the one of root.
func pidsWithRoot(root string) ([]int, error) {
	want, err := statID(root)
	if err != nil {
		return nil, err
	}
	global, err := statID("/")
	if err != nil {
		return nil, err
	}
	if want == global {
		return nil, fmt.Errorf("%s is the root of the host", root)
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 {
			continue
		}
		// Kernel processes and processes that just ended have no root.
		if got, err := statID(filepath.Join("/proc", e.Name(), "root")); err == nil && got == want {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// killAllWithRoot kills every process whose root directory is root and waits
// until there are none. It repeats, because a process may fork meanwhile.
func killAllWithRoot(root string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		pids, err := pidsWithRoot(root)
		if errors.Is(err, os.ErrNotExist) || (err == nil && len(pids) == 0) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, pid := range pids {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("processes %v of the container still run after SIGKILL", pids)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// procUsage is what a process uses now, from /proc/PID/psinfo.
type procUsage struct {
	cpu      time.Duration
	rssBytes uint64
}

// readProcUsage reads the 64-bit psinfo_t of <sys/procfs.h>.
func readProcUsage(pid int) (procUsage, error) {
	const (
		offRSS     = 104 // pr_rssize, in KB
		offTimeSec = 128 // pr_time.tv_sec
		offTimeNs  = 136 // pr_time.tv_nsec
		size       = 448
	)
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "psinfo"))
	if err != nil {
		return procUsage{}, err
	}
	if len(data) < size {
		return procUsage{}, fmt.Errorf("psinfo of %d has %d bytes, want %d", pid, len(data), size)
	}
	be := binary.BigEndian
	return procUsage{
		cpu:      time.Duration(be.Uint64(data[offTimeSec:]))*time.Second + time.Duration(be.Uint32(data[offTimeNs:])),
		rssBytes: be.Uint64(data[offRSS:]) * 1024,
	}, nil
}

// usageMeter adds up the use of a container. AIX only reports CPU time per
// living process, so the time of processes that ended since is kept here, as
// far as an earlier call has seen it.
type usageMeter struct {
	live map[int]time.Duration
	past time.Duration
}

type containerUsage struct {
	cpu      time.Duration
	rssBytes uint64
	pids     int

	memoryLimit uint64 // in bytes, 0 without one
}

func (u containerUsage) metrics() *cgroupstats.Metrics {
	limit := u.memoryLimit
	if limit == 0 {
		limit = math.MaxUint64 // what "no limit" is in cgroup v1
	}
	return &cgroupstats.Metrics{
		Pids: &cgroupstats.PidsStat{Current: uint64(u.pids)},
		CPU:  &cgroupstats.CPUStat{Usage: &cgroupstats.CPUUsage{Total: uint64(u.cpu)}},
		Memory: &cgroupstats.MemoryStat{
			RSS:      u.rssBytes,
			TotalRSS: u.rssBytes,
			Usage:    &cgroupstats.MemoryEntry{Usage: u.rssBytes, Limit: limit},
		},
	}
}

func (m *usageMeter) read(pids []int) containerUsage {
	u := containerUsage{}
	now := make(map[int]time.Duration, len(pids))
	for _, pid := range pids {
		p, err := readProcUsage(pid)
		if err != nil {
			continue
		}
		now[pid] = p.cpu
		u.cpu += p.cpu
		u.rssBytes += p.rssBytes
		u.pids++
	}
	for pid, before := range m.live {
		// A lower value is another process that got the same PID.
		if cpu, ok := now[pid]; !ok || cpu < before {
			m.past += before
		}
	}
	m.live = now
	u.cpu += m.past
	return u
}

// namefsMountAt mounts the directory or file src over dst.
func namefsMountAt(src, dst string, opts ...string) error {
	return runHostCmd("mount", "-v", "namefs", "-o", strings.Join(opts, ","), src, dst)
}

func unmount(path string) error { return runHostCmd("umount", path) }

// mountPoints returns all mount points of the host.
func mountPoints() (map[string]bool, error) {
	entries, err := mountinfo.GetMounts(nil)
	if err != nil {
		return nil, fmt.Errorf("read the mount table: %w", err)
	}
	points := make(map[string]bool, len(entries))
	for _, e := range entries {
		points[e.Mountpoint] = true
	}
	return points, nil
}

// removeTree removes a directory tree, unless something is mounted in it.
func removeTree(dir string) error {
	mounted, err := pathHasMounts(dir)
	if err != nil {
		return err
	}
	if mounted {
		return fmt.Errorf("not removing %s: there are mounts in it", dir)
	}
	return os.RemoveAll(dir)
}

func runHostCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = "/"
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w\n%s", name, args, err, out)
	}
	return nil
}

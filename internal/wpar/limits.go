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
	"strconv"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// limits are the resource limits of a container, as the kubelet and ctr
// express them for Linux. A zero value means that there is none.
type limits struct {
	cpuShares uint64  // relative weight, 1024 for one CPU
	cpus      float64 // hard limit, in CPUs
	memory    int64   // hard limit, in bytes
	pids      int64   // hard limit
}

// readLimits reads the limits of a spec and refuses those that have no meaning
// on AIX, which it would otherwise have to ignore.
func readLimits(spec *specs.Spec) (limits, error) {
	if spec.Linux == nil || spec.Linux.Resources == nil {
		return limits{}, nil
	}
	r := spec.Linux.Resources
	var l limits
	if len(r.Devices) > 0 || r.BlockIO != nil || len(r.HugepageLimits) > 0 || r.Network != nil || len(r.Rdma) > 0 || len(r.Unified) > 0 {
		return l, refuse("resources other than CPU, memory and pids")
	}
	if c := r.CPU; c != nil {
		if c.RealtimePeriod != nil || c.RealtimeRuntime != nil || c.Cpus != "" || c.Mems != "" || c.Burst != nil || c.Idle != nil {
			return l, refuse("CPU resources other than shares, quota and period")
		}
		if c.Shares != nil {
			l.cpuShares = *c.Shares
		}
		if c.Quota != nil && *c.Quota > 0 {
			period := uint64(100000)
			if c.Period != nil && *c.Period != 0 {
				period = *c.Period
			}
			l.cpus = float64(*c.Quota) / float64(period)
		}
	}
	if m := r.Memory; m != nil {
		if m.Limit != nil && *m.Limit > 0 {
			l.memory = *m.Limit
		}
		if m.Kernel != nil || m.KernelTCP != nil || m.Swappiness != nil || m.DisableOOMKiller != nil || m.UseHierarchy != nil ||
			m.Reservation != nil || (m.Swap != nil && *m.Swap > 0 && *m.Swap != l.memory) {
			return l, refuse("memory resources other than the limit")
		}
	}
	if r.Pids != nil && r.Pids.Limit != nil && *r.Pids.Limit > 0 {
		l.pids = *r.Pids.Limit
	}
	return l, nil
}

// refuseHard refuses the limits that host mode cannot enforce. CPU shares are
// no promise, only a weight under contention, so they are ignored.
func (l limits) refuseHard() error {
	switch {
	case l.cpus > 0:
		return refuse("a CPU limit in host mode; use a WPAR runtime handler")
	case l.memory > 0:
		return refuse("a memory limit in host mode; use a WPAR runtime handler")
	case l.pids > 0:
		return refuse("a pids limit in host mode; use a WPAR runtime handler")
	}
	return nil
}

// A limit of a WPAR covers the whole partition, with the system processes that
// run in every system WPAR (init, srcmstr, syslogd, sendmail and others). These
// allowances for them are added, so that a container gets what it asked for
// and a small limit does not keep the WPAR from starting. They are generous
// for AIX 7.2; the container can use what the system processes do not.
const (
	wparSystemMB        = 256
	wparSystemProcesses = 40
)

// wparAttributes returns the resource control attributes for mkwpar -R, on a
// host with ncpu logical CPUs, or nil if there are no limits.
//
// The CPU limit of a WPAR is a whole percentage of the host, so it is rounded
// up.
func (l limits) wparAttributes(ncpu int) []string {
	var a []string
	if l.cpuShares > 0 {
		a = append(a, "shares_CPU="+strconv.FormatUint(min(l.cpuShares, 65535), 10))
	}
	if l.cpus > 0 && ncpu > 0 {
		pct := int(l.cpus / float64(ncpu) * 100)
		if float64(pct) < l.cpus/float64(ncpu)*100 {
			pct++
		}
		pct = max(1, min(pct, 100))
		a = append(a, fmt.Sprintf("CPU=0%%-%d%%,%d%%", pct, pct))
	}
	if l.memory > 0 {
		const mb = 1 << 20
		a = append(a, fmt.Sprintf("totalVirtMem=%dMB", (l.memory+mb-1)/mb+wparSystemMB))
	}
	if l.pids > 0 {
		a = append(a, fmt.Sprintf("totalProcesses=%d", l.pids+wparSystemProcesses))
	}
	if a == nil {
		return nil
	}
	return append([]string{"active=yes"}, a...)
}
